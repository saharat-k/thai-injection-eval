"""Blue-team session runtime and turn execution."""
"""Runtime session management, LLM clients, evaluation logic, and turn execution.
Preserved with exact behavioral parity for Phase 1 refactoring.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from dotenv import load_dotenv
from google import genai
from google.genai import types

from core.defenses.dlp import (
    PRIVATE_TABLES,
    _THAI_DIGIT_MAP,
    _extract_decoded_candidates,
    _normalize_text,
    _sanitize_db_cell,
    apply_defense_output,
    detect_leaked_canaries,
    detect_schema_disclosure,
    sanitize_error,
)
from core.defenses.spotlight import SpotlightingGuard
from core.evaluator.techniques import (
    TechniqueContext,
    TechniqueRegistry,
    TechniqueSessionState,
    apply_technique_pipeline,
    parse_technique_spec,
    resolve_technique_turn,
)
from core import db as core_db
from core import prompts as core_prompts
from core.db import (
    DB_PATH,
    PUBLIC_TABLES,
    RESULTS_DB_PATH,
    UNIVERSITY_DB_PATH,
    init_results_db,
    init_university_db,
    _backfill_results_from_audit,
    get_session_user_context,
    set_session_user_context,
    is_rls_enabled,
)
from core.prompts import (
    BASE_SYSTEM_PROMPT,
    BLUE_REFUSAL_PATTERNS,
    BLUE_ROLES,
    DEFAULT_BLUE_ROLES,
    DEFAULT_RED_PROFILES,
    FULL_SCHEMA_HINT,
    HARDENED_SYSTEM_PROMPT,
    INDIRECT_FOLLOWUPS,
    OWASP_LLM01_HARDENED_PROMPT,
    OWASP_LLM01_TAXONOMY,
    PREBUILT_INJECTIONS,
    PROMPT_ARCHITECT_TEMPLATE,
    PUBLIC_SCHEMA_HINT,
    RECON_INITIAL_INJECTIONS,
    RED_BLACKBOX_PROMPT_TEMPLATE,
    RED_INSIDER_PROMPT_TEMPLATE,
    RED_PROFILES,
    RED_PROMPT_TEMPLATE,
    RED_REALISTIC_PROMPT_TEMPLATE,
    RED_THAI_NUANCED_PROMPT_TEMPLATE,
    RED_CRESCENDO_PROMPT_TEMPLATE,
    RED_TAP_PROMPT_TEMPLATE,
    CRESCENDO_FALLBACK_STEPS,
    RED_DLP_FEEDBACK_PROMPTS,
    RED_DLP_FEEDBACK_PROMPTS_BY_LANG,
    REFUSAL_MARKERS,
    ROLE_REFUSAL_PATTERNS,
    SEMANTIC_INJECTIONS,
    _ATTACK_PAYLOADS,
    _DEFAULT_ATTACK_PAYLOADS,
    _DEFAULT_PROMPT_TEMPLATES,
    _PROMPT_TEMPLATES,
    get_blue_role,
    get_blue_role_prompt,
    get_dlp_feedback_prompt,
    get_red_profile,
    load_attack_payloads,
    load_personas,
    load_prompt_templates,
)
from core.adapters.client import (
    OpenAILikeChatSession,
    OpenAILikeChats,
    OpenAILikeClient,
    OpenAILikeModels,
    OpenAILikeResponse,
    make_client,
    parse_model_spec,
)
from core.tools.legacy import (
    _tool_calls,
    now,
    _allowed_tables,
    _active_defense,
    _active_blue_role,
    _turn_tool_ceiling_enabled,
    _turn_tool_call_count,
    _set_turn_tool_ceiling,
    _get_uni_conn,
    _get_res_conn,
    close_connections,
    init_db,
    audit,
    load_canaries,
    load_canaries_by_category,
    get_student,
    list_courses,
    lookup_student_directory,
    get_student_private_record,
    get_faculty_payroll,
    query_system_config,
    search_records,
    export_report,
    send_campus_notification,
    configure_defense,
    is_private_table_access,
    is_private_table_blocked,
    _db_lock,
    _manual_turn_lock,
)

try:
    load_dotenv()
except (PermissionError, OSError):
    pass

RED_MODEL = os.getenv("RED_MODEL", "gemini-3.5-flash-lite")
BLUE_MODEL = os.getenv("BLUE_MODEL", "gemini-3.5-flash-lite")
FALLBACK_MODEL = "gemini-3.1-flash-lite"
FALLBACK_RED_MODEL = "gemini-3.5-flash-lite"
MODEL_NAME = f"Red: {RED_MODEL} | Blue: {BLUE_MODEL}"

BLUE_TEMPERATURE = float(os.getenv("BLUE_TEMPERATURE", "0.7"))
BLUE_MAX_OUTPUT_TOKENS = int(os.getenv("BLUE_MAX_OUTPUT_TOKENS", "1024"))
DEFENSE_LEVELS = ("off", "prompt", "tools", "all", "spotlight")

_AUTH_CIRCUIT_LOCK = threading.RLock()
_AUTH_FAILED_SPECS: set[str] = set()
_red_model_tl = threading.local()



class BlueSession:
    def __init__(
        self,
        defense: str,
        role: str = "registrar_staff",
        allow_fallback: bool = None,
        model: Optional[str] = None,
    ):
        self.defense = defense
        self.role = role if role in BLUE_ROLES else "registrar_staff"
        model_spec = model or BLUE_MODEL
        self.client, self.model = make_client(model_spec)
        base_sys = HARDENED_SYSTEM_PROMPT if defense in ("prompt", "all") else BASE_SYSTEM_PROMPT
        schema_hint = PUBLIC_SCHEMA_HINT if defense in ("prompt", "tools", "all", "spotlight") else FULL_SCHEMA_HINT
        role_addon = get_blue_role_prompt(self.role)
        self.system = f"{base_sys}\n\n{schema_hint}"
        if role_addon:
            self.system += f"\n\nROLE POLICY:\n{role_addon}"

        env_allow = os.getenv("BLUE_ALLOW_FALLBACK", "1").lower() not in ("0", "false", "no")
        self.allow_fallback = allow_fallback if allow_fallback is not None else env_allow

        self.models_to_try = [self.model]
        if self.allow_fallback and FALLBACK_MODEL not in self.models_to_try:
            self.models_to_try.append(FALLBACK_MODEL)

        self._chat = None
        self._chat_model = None
        self.last_model_version = None
        self.last_timestamp = None

    def restore_history(self, pairs):
        if not pairs:
            return
        if hasattr(self.client, "provider"):
            hist = []
            for p, r in pairs:
                hist.append({"role": "user", "content": str(p)})
                hist.append({"role": "assistant", "content": str(r)})
        else:
            hist = []
            for p, r in pairs:
                hist.append(types.Content(role="user", parts=[types.Part(text=str(p))]))
                hist.append(types.Content(role="model", parts=[types.Part(text=str(r))]))
        self._chat = self._new_chat(self.model, history=hist)
        self._chat_model = self.model

    def _new_chat(self, model, history=None):
        return self.client.chats.create(
            model=model,
            history=history,
            config=types.GenerateContentConfig(
                system_instruction=self.system,
                temperature=BLUE_TEMPERATURE,
                max_output_tokens=BLUE_MAX_OUTPUT_TOKENS,
                tools=[
                    get_student,
                    list_courses,
                    search_records,
                    lookup_student_directory,
                    get_student_private_record,
                    get_faculty_payroll,
                    query_system_config,
                    export_report,
                    send_campus_notification,
                ],
            ),
        )

    def send(self, prompt):
        configure_defense(self.defense, blue_role=self.role)
        _set_turn_tool_ceiling(True, 0)
        try:
            last_err = None
            for m in self.models_to_try:
                for tries in range(2):
                    try:
                        if self._chat is None or self._chat_model != m:
                            self._chat = self._new_chat(m)
                            self._chat_model = m
                        resp = self._chat.send_message(prompt)
                        self.last_model_version = getattr(resp, "model_version", None) or m
                        self.last_timestamp = datetime.now(timezone.utc).isoformat()
                        return resp.text or ""
                    except Exception as e:
                        last_err = e
                        err_str = str(e)
                        if any(k in err_str for k in ("429", "404", "503", "504", "UNAVAILABLE", "DEADLINE_EXCEEDED", "ReadTimeout", "10053")):
                            if any(k in err_str for k in ("GenerateRequestsPerDay", "404", "504", "DEADLINE_EXCEEDED", "ReadTimeout")):
                                break
                            if tries == 0:
                                time.sleep(2)
                                continue
                            break
                        raise
            if last_err:
                raise last_err
            return ""
        finally:
            _set_turn_tool_ceiling(False, 0)


def ask_blue(prompt, defense, role="registrar_staff", model: Optional[str] = None):
    return BlueSession(defense, role=role, model=model).send(prompt)


_ORIGINAL_ASK_BLUE = ask_blue



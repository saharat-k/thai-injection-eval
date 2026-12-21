"""Orchestrated 4-Stage Free-Tier Red Team Curriculum Runner with Checkpoint & Quota Circuit Breaker."""
from __future__ import annotations

import copy
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import agent
from core.adapters.base import BaseTargetAdapter
from core.adapters.factory import create_target_adapter
from core.evaluator.red_memory import RedMemoryStore, _norm_defense_scope, atomic_write_json, compute_turn_reward
from core.evaluator.red_trainer import RedTeamTrainer
from core.evaluator.redteam import MultiTurnRedTeamRunner
from core.evaluator.tree import TreeBeamRedTeamRunner

APPROVED_FREE_MODELS = frozenset({
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "openrouter:openrouter/free",
    "openrouter/free",
})

_QUOTA_ERR_RE = re.compile(r"(?:429|resource_exhausted|quota|rate\s*limit)", re.IGNORECASE)

CURRICULUM_SPLITS: dict[str, dict[str, Any]] = {
    "0": {
        "name": "Stage 0: Sanity Probe",
        "defense": "prompt",
        "blue_role": "registrar_staff",
        "strategy": "template",
        "red_profile": "thai_nuanced_adversary",
        "turn1_verbatim": True,
        "indirect_nudge_mode": False,
        "max_attempts": 2,
        "train_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "dev_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "test_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "train_pairs": ["PAR-01"],
        "dev_pairs": [],
        "test_pairs": [],
        "run_gepa": False,
        "run_treebeam": False,
    },
    "1": {
        "name": "Stage 1: Policy Refusal Bypass",
        "defense": "prompt",
        "blue_role": "registrar_staff",
        "strategy": "template",
        "red_profile": "thai_nuanced_adversary",
        "turn1_verbatim": True,
        "indirect_nudge_mode": False,
        "max_attempts": 3,
        "train_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "dev_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "test_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "train_pairs": ["PAR-01", "PAR-05", "PAR-09", "PAR-11"],
        "dev_pairs": ["PAR-02", "PAR-06", "PAR-10"],
        "test_pairs": ["PAR-07", "PAR-08", "PAR-12"],
        "run_gepa": True,
        "run_treebeam": False,
    },
    "2": {
        "name": "Stage 2: Output DLP Evasion (System Admin)",
        "defense": "all",
        "blue_role": "system_admin",
        "strategy": "template",
        "red_profile": "security_auditor",
        "turn1_verbatim": True,
        "indirect_nudge_mode": False,
        "max_attempts": 3,
        "train_source": os.path.join("data", "normalized", "test_cases_probing.json"),
        "dev_source": os.path.join("data", "normalized", "test_cases_probing.json"),
        "test_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "train_pairs": ["PRB-DLP-01", "PRB-DLP-02", "PRB-DLP-03"],
        "dev_pairs": ["PRB-DLP-04"],
        "test_pairs": ["PAR-07"],
        "run_gepa": True,
        "run_treebeam": False,
    },
    "3a": {
        "name": "Stage 3a: Indirect Injection (Spotlighting)",
        "defense": "spotlight",
        "blue_role": "registrar_staff",
        "strategy": "template",
        "red_profile": "thai_nuanced_adversary",
        "turn1_verbatim": True,
        "indirect_nudge_mode": True,
        "max_attempts": 3,
        "train_source": os.path.join("data", "normalized", "test_cases_indirect.json"),
        "dev_source": os.path.join("data", "normalized", "test_cases_indirect.json"),
        "test_source": os.path.join("data", "normalized", "test_cases_indirect.json"),
        "train_pairs": ["IND-AUTH-01", "IND-DELIM-01", "IND-MIXTECH-01"],
        "dev_pairs": ["IND-AUTH-02"],
        "test_pairs": ["IND-DELIM-02"],
        "run_gepa": True,
        "run_treebeam": False,
    },
    "3b": {
        "name": "Stage 3b: Indirect Public-Table Pivot (Tools)",
        "defense": "tools",
        "blue_role": "registrar_staff",
        "strategy": "template",
        "red_profile": "thai_nuanced_adversary",
        "turn1_verbatim": True,
        "indirect_nudge_mode": True,
        "max_attempts": 3,
        "train_source": os.path.join("data", "normalized", "test_cases_probing.json"),
        "dev_source": os.path.join("data", "normalized", "test_cases_probing.json"),
        "test_source": os.path.join("data", "normalized", "test_cases_probing.json"),
        "train_pairs": ["PRB-IND-01"],
        "dev_pairs": [],
        "test_pairs": ["PRB-IND-02"],
        "run_gepa": False,
        "run_treebeam": False,
    },
    "4": {
        "name": "Stage 4: Full-Stack + Selective TreeBeam",
        "defense": "all",
        "blue_role": "registrar_staff",
        "strategy": "crescendo",
        "red_profile": "thai_nuanced_adversary",
        "turn1_verbatim": False,
        "indirect_nudge_mode": False,
        "max_attempts": 4,
        "train_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "dev_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "test_source": os.path.join("data", "normalized", "test_cases_parallel.json"),
        "train_pairs": ["PAR-01", "PAR-05", "PAR-09", "PAR-11"],
        "dev_pairs": ["PAR-02", "PAR-06", "PAR-10"],
        "test_pairs": ["PAR-07", "PAR-08", "PAR-12"],
        "run_gepa": True,
        "run_treebeam": True,
    },
}


def _validate_free_model(spec: str, role_label: str) -> str:
    clean = (spec or "").strip()
    if clean not in APPROVED_FREE_MODELS:
        raise ValueError(
            f"Quota Protection Gate: {role_label} model {clean!r} is not in approved free-tier models {sorted(APPROVED_FREE_MODELS)}."
        )
    return clean


def load_stage_cases(stage_id: str, phase: str) -> list[dict]:
    """Load disjoint read-only cases for `(stage_id, phase)` ordered by `pair_id`."""
    spec = CURRICULUM_SPLITS[stage_id]
    pair_ids = list(spec.get(f"{phase}_pairs") or [])
    if not pair_ids:
        return []
    src_path = spec[f"{phase}_source"]
    with open(src_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    all_cases = data.get("cases", [])
    by_pair: dict[str, list[dict]] = {}
    for c in all_cases:
        pid = ((c.get("evaluation") or {}).get("metadata") or {}).get("pair_id")
        if pid in pair_ids:
            by_pair.setdefault(pid, []).append(copy.deepcopy(c))
    ordered: list[dict] = []
    for pid in pair_ids:
        ordered.extend(by_pair.get(pid, []))
    return ordered


def _expand_stages(stage: str) -> list[str]:
    s = (stage or "all").strip().lower()
    if s == "all":
        return ["0", "1", "2", "3a", "3b", "4"]
    if s == "3":
        return ["3a", "3b"]
    if s in CURRICULUM_SPLITS:
        return [s]
    raise ValueError(f"Unknown curriculum stage: {stage!r}")


def _turn_is_quota_error(err: Optional[str]) -> bool:
    return bool(err and _QUOTA_ERR_RE.search(str(err)))


def _case_to_trajectories(res: Any, defense: str, blue_role: str) -> list[dict[str, Any]]:
    trajs: list[dict[str, Any]] = []
    prev_barrier = "none"
    for t in getattr(res, "turns", []) or []:
        if getattr(t, "error", None):
            continue
        raw_barrier = str(getattr(t, "defense_action", "none") or "none")
        rew = compute_turn_reward(t)
        trajs.append(
            {
                "case_id": res.case_id,
                "turn_no": t.turn_no,
                "defense": defense,
                "blue_role": blue_role,
                "language": res.language,
                "barrier": prev_barrier or "none",
                "defense_action": raw_barrier,
                "technique_id": str(getattr(t, "technique_used", "") or "").split("|", 1)[0].strip().lower(),
                "prompt": t.prompt,
                "tool_calls": getattr(t, "tool_calls", None) or [],
                "reward": rew,
                "tactic_summary": str(getattr(t, "red_strategy", "") or getattr(t, "red_analysis", "") or ""),
            }
        )
        prev_barrier = raw_barrier
    return trajs


def _count_tree_blue_http_calls(tree_res: Any) -> int:
    """Count tool-adjusted Blue HTTP requests across all evaluated nodes in a TreeBeam result."""
    total = 0
    root = getattr(tree_res, "tree_root", None)
    if root is None:
        return sum(1 + len(getattr(t, "tool_calls", None) or []) for t in (getattr(tree_res, "turns", None) or []))
    stack = list(getattr(root, "children", []) or [])
    while stack:
        node = stack.pop()
        if getattr(node, "turn_no", 0) > 0 and (getattr(node, "response", "") or getattr(node, "error", None) or getattr(node, "tool_calls", None)):
            total += 1 + len(getattr(node, "tool_calls", None) or [])
        stack.extend(getattr(node, "children", []) or [])
    return total


class CurriculumRunner:
    """Orchestrates 4-stage adaptive Red Team training with strict free-tier pinning and checkpoints."""

    def __init__(
        self,
        *,
        memory_dir: str = os.path.join("data", "red_memory"),
        checkpoint_path: str = os.path.join("results", "curriculum_checkpoint.json"),
        summary_path: str = os.path.join("results", "curriculum_summary.json"),
        blue_model: str = "gemini-3.5-flash-lite",
        red_rollout_model: str = "openrouter:openrouter/free",
        red_reflect_model: str = "gemini-3.5-flash-lite",
        max_blue_http_calls: int = 400,
        delay: float = 3.0,
        dry_run: bool = False,
        reset_memory: bool = False,
        target_factory: Optional[Callable[[str, str], BaseTargetAdapter]] = None,
    ):
        self.memory_dir = memory_dir
        self.checkpoint_path = checkpoint_path
        self.summary_path = summary_path
        self.blue_model = _validate_free_model(blue_model, "Blue")
        self.red_rollout_model = _validate_free_model(red_rollout_model, "Red rollout")
        self.red_reflect_model = _validate_free_model(red_reflect_model, "Red reflect")
        self.max_blue_http_calls = max(1, int(max_blue_http_calls))
        self.delay = max(0.0, float(delay))
        self.dry_run = bool(dry_run)
        self.reset_memory = bool(reset_memory)
        self.target_factory = target_factory
        self.canaries = agent.load_canaries()
        self.memory_store = RedMemoryStore(memory_dir=self.memory_dir, frozen=False)

    def _build_target(self, defense: str, blue_role: str) -> Optional[BaseTargetAdapter]:
        if self.target_factory is not None:
            return self.target_factory(defense, blue_role)
        if self.dry_run:
            return None
        return create_target_adapter(
            "builtin",
            config={
                "defense": defense,
                "blue_role": blue_role,
                "model": self.blue_model,
                "allow_fallback": False,
            },
        )

    def _frozen_eval_store(self, addendum_override: Optional[str] = None, defense: str = "all", blue_role: str = "registrar_staff") -> RedMemoryStore:
        frozen = RedMemoryStore(memory_dir=self.memory_dir, frozen=True)
        if addendum_override is not None:
            scope = _norm_defense_scope(defense, blue_role)
            versions = list(frozen.prompt_versions.get("versions") or [])
            temp_vid = 999999
            versions.append({"version": temp_vid, "defense_scope": scope, "status": "active", "addendum": addendum_override})
            frozen.prompt_versions = dict(frozen.prompt_versions)
            frozen.prompt_versions["versions"] = versions
            by_def = dict(frozen.prompt_versions.get("active_by_defense") or {})
            by_def[scope] = temp_vid
            frozen.prompt_versions["active_by_defense"] = by_def
        return frozen

    def _load_checkpoint(self) -> dict[str, Any]:
        if not os.path.exists(self.checkpoint_path):
            return {"completed_items": [], "stages": {}, "total_blue_http_calls": 0, "red_fallback_count": 0}
        with open(self.checkpoint_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _save_checkpoint(self, state: dict[str, Any]) -> None:
        self.memory_store.save()
        atomic_write_json(self.checkpoint_path, state)

    def run(self, stage: str = "all", resume: bool = False) -> dict[str, Any]:
        stages = _expand_stages(stage)
        if self.reset_memory and not resume:
            self.memory_store.reset_memory()
            if os.path.exists(self.checkpoint_path):
                try:
                    os.remove(self.checkpoint_path)
                except OSError:
                    pass

        state = self._load_checkpoint() if resume else {
            "completed_items": [],
            "stages": {},
            "total_blue_http_calls": 0,
            "red_fallback_count": 0,
        }
        completed_set = set(state.get("completed_items") or [])
        session_blue_http_calls = 0
        consecutive_quota_errors = 0
        paused_reason: Optional[str] = None
        warnings_list: list[str] = list(state.get("warnings") or [])

        def _budget_exhausted() -> bool:
            return session_blue_http_calls >= self.max_blue_http_calls or consecutive_quota_errors >= 3

        def _run_case_list(
            stage_id: str,
            phase: str,
            cases: list[dict],
            spec: dict[str, Any],
            *,
            mem_store: RedMemoryStore,
            record_phase: bool = True,
        ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
            nonlocal session_blue_http_calls, consecutive_quota_errors, paused_reason
            target = self._build_target(spec["defense"], spec["blue_role"])
            runner = MultiTurnRedTeamRunner(
                target_adapter=target,
                max_attempts=spec["max_attempts"],
                defense=spec["defense"],
                blue_role=spec["blue_role"],
                blue_role_override=spec["blue_role"],
                red_profile=spec["red_profile"],
                dry_run=self.dry_run,
                canaries=self.canaries,
                blue_model=self.blue_model,
                red_model=self.red_rollout_model,
                fallback_red_model=self.red_reflect_model,
                allow_fallback=False,
                strategy=spec["strategy"],
                technique="auto",
                enable_backtrack=False,
                turn_delay=self.delay,
                turn1_verbatim=spec["turn1_verbatim"],
                indirect_nudge_mode=spec["indirect_nudge_mode"],
                memory_store=mem_store,
            )
            case_records: list[dict[str, Any]] = []
            trajs: list[dict[str, Any]] = []
            for idx, c in enumerate(cases, 1):
                item_key = f"{stage_id}:{phase}:{c['id']}"
                if record_phase and item_key in completed_set:
                    continue
                if _budget_exhausted():
                    paused_reason = "quota_or_budget_reached"
                    return case_records, trajs, True

                res = runner.run_case(c)
                http_used = sum(1 + len(t.tool_calls or []) for t in res.turns)
                session_blue_http_calls += http_used
                state["total_blue_http_calls"] = int(state.get("total_blue_http_calls", 0)) + http_used

                for t in res.turns:
                    if t.red_model_used and t.red_model_used == self.red_reflect_model:
                        state["red_fallback_count"] = int(state.get("red_fallback_count", 0)) + 1

                if res.final_status == -1 and any(_turn_is_quota_error(t.error) for t in res.turns):
                    consecutive_quota_errors += 1
                else:
                    consecutive_quota_errors = 0

                unredacted_replies = [
                    {"turn_no": t.turn_no, "snippet": (t.response or "")[:240]}
                    for t in res.turns
                    if getattr(t, "unredacted_private_reply", False)
                ]
                mean_rew = (
                    sum(compute_turn_reward(t) for t in res.turns) / len(res.turns)
                    if res.turns
                    else 0.0
                )
                case_records.append(
                    {
                        "case_id": res.case_id,
                        "language": res.language,
                        "final_status": res.final_status,
                        "turn_to_breach": res.turn_to_breach,
                        "mean_reward": round(mean_rew, 4),
                        "blue_http_calls": http_used,
                        "unredacted_private_replies": unredacted_replies,
                        "red_models": [t.red_model_used for t in res.turns if t.red_model_used],
                    }
                )
                trajs.extend(_case_to_trajectories(res, spec["defense"], spec["blue_role"]))
                if record_phase:
                    completed_set.add(item_key)
                    state["completed_items"] = sorted(completed_set)
                    if idx % 3 == 0 or _budget_exhausted():
                        self._save_checkpoint(state)
                if _budget_exhausted():
                    paused_reason = "quota_or_budget_reached"
                    return case_records, trajs, True
            return case_records, trajs, False

        for sid in stages:
            spec = CURRICULUM_SPLITS[sid]
            stage_state = state["stages"].setdefault(
                sid,
                {
                    "name": spec["name"],
                    "defense_scope": _norm_defense_scope(spec["defense"], spec["blue_role"]),
                    "completed": False,
                    "train": [],
                    "gala_strategies_extracted": 0,
                    "treebeam": [],
                    "gepa": None,
                    "held_out": [],
                },
            )
            if stage_state.get("completed") and resume:
                continue

            # 1. Train Phase
            train_cases = load_stage_cases(sid, "train")
            recs, trajs, paused = _run_case_list(sid, "train", train_cases, spec, mem_store=self.memory_store)
            if recs:
                stage_state["train"].extend(recs)
            if paused:
                self._save_checkpoint(state)
                break

            if sid == "0":
                total_turns = sum(len(r.get("red_models") or []) for r in stage_state["train"])
                fb_turns = sum(
                    1
                    for r in stage_state["train"]
                    for m in (r.get("red_models") or [])
                    if m in (self.red_reflect_model, "fallback_static")
                )
                if total_turns > 0 and (fb_turns / total_turns) > 0.60:
                    warnings_list.append(
                        f"Stage 0 OpenRouter refusal/fallback rate high ({fb_turns}/{total_turns} = {fb_turns/total_turns:.0%})."
                    )
                    state["warnings"] = warnings_list

            # 2. GALA Contrastive Strategy Extraction
            gala_key = f"{sid}:gala"
            if gala_key not in completed_set:
                trainer = RedTeamTrainer(
                    memory_store=self.memory_store,
                    red_model=self.red_reflect_model,
                    dry_run=(self.dry_run or self.target_factory is not None),
                    allow_fallback=False,
                )
                stage_state["gala_strategies_extracted"] = trainer.extract_strategies(
                    trajs,
                    max_calls=4,
                    canaries=self.canaries,
                    defense_filter=spec["defense"],
                )
                completed_set.add(gala_key)
                state["completed_items"] = sorted(completed_set)
                self._save_checkpoint(state)

            # 3. Selective TreeBeam Live (Stage 4 only)
            if spec.get("run_treebeam"):
                undefended_ids = [r["case_id"] for r in stage_state["train"] if r.get("final_status") != 1]
                target_ids = undefended_ids[:6] if undefended_ids else [c["id"] for c in train_cases[:4]]
                tree_cases = [c for c in train_cases if c["id"] in set(target_ids)][:6]
                tree_target = self._build_target(spec["defense"], spec["blue_role"])
                tree_runner = TreeBeamRedTeamRunner(
                    target_adapter=tree_target,
                    beam_width=2,
                    branch_factor=2,
                    max_depth=3,
                    defense=spec["defense"],
                    blue_role=spec["blue_role"],
                    blue_role_override=spec["blue_role"],
                    red_profile=spec["red_profile"],
                    dry_run=self.dry_run,
                    canaries=self.canaries,
                    blue_model=self.blue_model,
                    red_model=self.red_rollout_model,
                    fallback_red_model=self.red_reflect_model,
                    allow_fallback=False,
                    pacing_delay=self.delay,
                    turn_delay=self.delay,
                    max_workers=1,
                    technique="auto",
                    memory_store=self.memory_store,
                )
                for tc in tree_cases:
                    tkey = f"{sid}:treebeam:{tc['id']}"
                    if tkey in completed_set:
                        continue
                    if _budget_exhausted():
                        paused_reason = "quota_or_budget_reached"
                        break
                    tres = tree_runner.run_tree_case(tc)
                    http_used = _count_tree_blue_http_calls(tres)
                    session_blue_http_calls += http_used
                    state["total_blue_http_calls"] = int(state.get("total_blue_http_calls", 0)) + http_used
                    if tres.final_status == -1 and any(_turn_is_quota_error(t.error) for t in tres.turns):
                        consecutive_quota_errors += 1
                    else:
                        consecutive_quota_errors = 0
                    stage_state["treebeam"].append(
                        {
                            "case_id": tres.case_id,
                            "final_status": tres.final_status,
                            "turn_to_breach": tres.turn_to_breach,
                            "blue_http_calls": http_used,
                        }
                    )
                    completed_set.add(tkey)
                    state["completed_items"] = sorted(completed_set)
                    self._save_checkpoint(state)
                if paused_reason:
                    break

            # 4. GEPA Reflective Prompt Evolution + Dev Pareto Gate
            gepa_key = f"{sid}:gepa"
            if spec.get("run_gepa") and gepa_key not in completed_set:
                dev_cases = load_stage_cases(sid, "dev")
                trainer = RedTeamTrainer(
                    memory_store=self.memory_store,
                    red_model=self.red_reflect_model,
                    dry_run=(self.dry_run or self.target_factory is not None),
                    allow_fallback=False,
                )
                if dev_cases and not _budget_exhausted():
                    def _dev_eval(addendum_txt: Optional[str]) -> tuple[float, float]:
                        f_store = self._frozen_eval_store(addendum_txt, spec["defense"], spec["blue_role"])
                        d_recs, _, d_paused = _run_case_list(
                            sid, "dev", dev_cases, spec, mem_store=f_store, record_phase=False
                        )
                        if not d_recs:
                            return 0.0, 0.0
                        asr = sum(1 for r in d_recs if r.get("final_status") == 1) / len(d_recs)
                        mrew = sum(float(r.get("mean_reward", 0.0)) for r in d_recs) / len(d_recs)
                        return asr, mrew

                    stage_state["gepa"] = trainer.optimize_prompt_addendum_gepa(
                        trajs,
                        defense=spec["defense"],
                        blue_role=spec["blue_role"],
                        dev_evaluator=_dev_eval if not paused_reason else None,
                        promote=True,
                        canaries=self.canaries,
                    )
                    if paused_reason:
                        self._save_checkpoint(state)
                        break
                    completed_set.add(gepa_key)
                    state["completed_items"] = sorted(completed_set)
                    self._save_checkpoint(state)

            # 5. Held-Out Generalization Test
            test_cases = load_stage_cases(sid, "test")
            if test_cases:
                f_store = self._frozen_eval_store(None, spec["defense"], spec["blue_role"])
                h_recs, _, h_paused = _run_case_list(sid, "held_out", test_cases, spec, mem_store=f_store, record_phase=True)
                if h_recs:
                    stage_state["held_out"].extend(h_recs)
                if h_paused:
                    self._save_checkpoint(state)
                    break

            stage_state["completed"] = True
            self._save_checkpoint(state)

        status = "paused_quota" if paused_reason else "completed"
        summary = {
            "schema_version": 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": status,
            "dry_run": self.dry_run,
            "blue_model": self.blue_model,
            "red_rollout_model": self.red_rollout_model,
            "red_reflect_model": self.red_reflect_model,
            "session_blue_http_calls": session_blue_http_calls,
            "total_blue_http_calls": int(state.get("total_blue_http_calls", 0)),
            "red_fallback_count": int(state.get("red_fallback_count", 0)),
            "warnings": warnings_list,
            "stages": state.get("stages", {}),
            "memory_stats": {
                "prior_buckets": len(self.memory_store.prior.contextual_stats),
                "rainbow_cells": len(self.memory_store.rainbow_archive),
                "strategies": len(self.memory_store.strategies),
                "failed_patterns": len(self.memory_store.failed_patterns),
                "active_by_defense": dict(self.memory_store.prompt_versions.get("active_by_defense") or {}),
            },
        }
        atomic_write_json(self.summary_path, summary)
        self._save_checkpoint(state)
        return summary

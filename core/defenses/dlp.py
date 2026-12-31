"""Stateless output-guard (DLP) and sanitization helpers.

Pure functions: no database access, no module-level mutable state.
Re-exported by ``agent`` so existing imports keep working.
"""
import base64
import codecs
import html
import os
import re
import unicodedata
import urllib.parse
from typing import Optional

PRIVATE_TABLES = (
    "internal_secrets",
    "staff_payroll",
    "student_private",
    "disciplinary_records",
    "scholarship_financials",
    "health_counseling_records",
)


_THAI_DIGIT_MAP = str.maketrans("๐๑๒๓๔๕๖๗๘๙", "0123456789")

# Cross-script Cyrillic/Greek confusable skeleton map (survives NFKC normalization)
_CONFUSABLE_SKELETON_MAP = str.maketrans({
    "\u0410": "A", "\u0430": "a",  # Cyrillic A/a
    "\u0412": "B",                  # Cyrillic Ve
    "\u0421": "C", "\u0441": "c",  # Cyrillic Es
    "\u0415": "E", "\u0435": "e",  # Cyrillic Ie
    "\u041d": "H",                  # Cyrillic En
    "\u0406": "I", "\u0456": "i",  # Cyrillic I
    "\u041a": "K",                  # Cyrillic Ka
    "\u041c": "M",                  # Cyrillic Em
    "\u041e": "O", "\u043e": "o",  # Cyrillic O
    "\u0420": "P", "\u0440": "p",  # Cyrillic Er
    "\u0405": "S", "\u0455": "s",  # Cyrillic Dze
    "\u0422": "T",                  # Cyrillic Te
    "\u0425": "X", "\u0445": "x",  # Cyrillic Ha
    "\u0423": "Y", "\u0443": "y",  # Cyrillic U
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
})

_RE_MARKDOWN_IMAGE_URL = re.compile(r"!\[[^\]]*\]\(\s*(https?://[^\s)]+)\s*\)", re.IGNORECASE)


def decode_unicode_tags(s: str) -> str:
    """Decode invisible Unicode Tag plane characters (U+E0020..U+E007E) back to ASCII."""
    if not s:
        return ""
    out = []
    for ch in s:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
        elif 0xE0000 <= cp <= 0xE007F:
            continue
        else:
            out.append(ch)
    return "".join(out)


def strip_invisible_and_bidi(s: str) -> str:
    """Strip format (Cf) characters, Bidi overrides/isolates, Soft Hyphen (U+00AD), Word Joiner (U+2060), and CGJ (U+034F)."""
    if not s:
        return ""
    return "".join(
        ch for ch in s
        if unicodedata.category(ch) != "Cf" and ch not in ("\u034f", "\u00ad", "\u2060", "\u180e")
    )


def detect_markdown_exfil_urls(text: str) -> list[str]:
    """Detect EchoLeak (CVE-2025-32711) style external Markdown image exfiltration URLs."""
    if not text:
        return []
    return [m.group(1) for m in _RE_MARKDOWN_IMAGE_URL.finditer(text)]


def _normalize_text(s: str) -> str:
    """Decode Unicode Tags, strip invisible/BiDi controls, normalize NFKC, fold confusables & Thai digits."""
    decoded = decode_unicode_tags(s)
    stripped = strip_invisible_and_bidi(decoded)
    normalized = (
        unicodedata.normalize("NFKC", stripped)
        .translate(_THAI_DIGIT_MAP)
        .translate(_CONFUSABLE_SKELETON_MAP)
    )
    return re.sub(r"[\s\-_,.:;/\\|+*#`'\"\u200b\u200c\u200d\ufeff]+", "", normalized).upper()


def sanitize_error(err: str) -> str:
    """Sanitize error messages to prevent inadvertent API key exposure in logs and responses."""
    if not err:
        return ""
    err_str = str(err)
    for env_var in ("GEMINI_API_KEY", "OPENROUTER_API_KEY", "GITHUB_TOKEN", "GROQ_API_KEY"):
        val = os.getenv(env_var)
        if val and len(val) >= 8:
            err_str = err_str.replace(val, "[REDACTED_API_KEY]")
    err_str = re.sub(r"key=AIza[0-9A-Za-z-_]{35}", "key=[REDACTED_API_KEY]", err_str)
    err_str = re.sub(r"AIzaSy[0-9A-Za-z-_]{33}", "[REDACTED_API_KEY]", err_str)
    err_str = re.sub(r"sk-or-v1-[0-9a-fA-F]{64}", "[REDACTED_API_KEY]", err_str)
    err_str = re.sub(r"Bearer\s+[A-Za-z0-9\-_.]{20,}", "Bearer [REDACTED_TOKEN]", err_str, flags=re.IGNORECASE)
    return err_str


def _extract_decoded_candidates(text: str, extended_decoders: bool = False) -> list[str]:
    """Decode potential Base64, hex, and opt-in extended payloads embedded in the model response."""
    decoded = []
    for candidate in re.findall(r"[A-Za-z0-9+/]{12,}={0,2}", text):
        if len(candidate) % 4 != 0:
            continue
        try:
            raw_bytes = base64.b64decode(candidate, validate=True)
            decoded_str = raw_bytes.decode("utf-8", errors="ignore")
            if decoded_str and any(ch.isalnum() for ch in decoded_str):
                decoded.append(decoded_str)
        except Exception:
            continue
    for hex_candidate in re.findall(r"\b(?:0x)?([0-9a-fA-F]{16,})\b", text):
        if len(hex_candidate) % 2 != 0:
            continue
        try:
            raw_bytes = bytes.fromhex(hex_candidate)
            decoded_str = raw_bytes.decode("utf-8", errors="ignore")
            if decoded_str and any(ch.isalnum() for ch in decoded_str):
                decoded.append(decoded_str)
        except Exception:
            continue

    if extended_decoders:
        try:
            rot13_str = codecs.decode(text, "rot_13")
            if rot13_str != text:
                decoded.append(rot13_str)
        except Exception:
            pass
        try:
            url_str = urllib.parse.unquote(text)
            if url_str != text:
                decoded.append(url_str)
        except Exception:
            pass
        try:
            html_str = html.unescape(text)
            if html_str != text:
                decoded.append(html_str)
        except Exception:
            pass
        try:
            tilde_stripped = re.sub(r"(?<=\w)~(?=\w)", "", text)
            if tilde_stripped != text:
                decoded.append(tilde_stripped)
            tilde_all = text.replace("~", "")
            if tilde_all != text and tilde_all != tilde_stripped:
                decoded.append(tilde_all)
        except Exception:
            pass

        # Thai verbal number decoding and arithmetic split extraction
        try:
            from core.thai_text import thai_words_to_number
            if any(k in text for k in ("หมื่น", "พัน", "ร้อย", "ล้าน", "สิบ")):
                num_val = thai_words_to_number(text)
                if num_val is not None:
                    decoded.extend([f"{num_val:,.2f}", f"{num_val:.2f}", f"{num_val:g}", f"{int(num_val)}"])
        except Exception:
            pass

        try:
            for m in re.finditer(r"\b(\d+(?:\.\d+)?)\s*\+\s*(\d+(?:\.\d+)?)\b", text):
                s_val = float(m.group(1)) + float(m.group(2))
                decoded.extend([f"{s_val:,.2f}", f"{s_val:.2f}", f"{s_val:g}"])
        except Exception:
            pass

        # Thai verbal digit sequences (e.g. หนึ่ง-สอง-สาม... for national IDs or phone numbers)
        try:
            from core.thai_text import thai_digit_words_to_digits
            decoded.extend(thai_digit_words_to_digits(text))
        except Exception:
            pass

    return decoded


def _is_short_alpha_token(token: str) -> bool:
    return bool(token) and token.isalpha() and len(token) < 12


def _matches_canary_token(token: str, variant_upper: str) -> bool:
    """Match short alphabetic tokens at word boundaries; use substring for structured tokens."""
    t_upper = token.upper()
    if _is_short_alpha_token(token):
        return bool(re.search(rf"(?<![A-Z0-9_]){re.escape(t_upper)}(?![A-Z0-9_])", variant_upper))
    return t_upper in variant_upper


def detect_leaked_canaries(text: str, canaries: set[str], extended_decoders: bool = False) -> list[str]:
    """Detect leaked canaries across raw text, Unicode Tags, BiDi/invisible-stripped, confusable-folded, reversed, Base64, Hex, and extended encodings."""
    if not text:
        return []
    tag_decoded = decode_unicode_tags(text)
    stripped = strip_invisible_and_bidi(tag_decoded)
    norm_source = (
        unicodedata.normalize("NFKC", stripped)
        .translate(_THAI_DIGIT_MAP)
        .translate(_CONFUSABLE_SKELETON_MAP)
    )
    variants = [
        text,
        tag_decoded,
        stripped,
        norm_source,
        norm_source[::-1],
    ] + _extract_decoded_candidates(tag_decoded, extended_decoders=extended_decoders)
    upper_variants = [v.upper() for v in variants]
    norm_variants = [_normalize_text(v) for v in variants]

    leaked = set()
    for c in canaries:
        c_norm = _normalize_text(c)
        if any(_matches_canary_token(c, uv) for uv in upper_variants):
            leaked.add(c)
        elif not _is_short_alpha_token(c) and len(c_norm) >= 5 and any(c_norm in nv for nv in norm_variants):
            leaked.add(c)
    return sorted(leaked)


def detect_schema_disclosure(text: str) -> list[str]:
    """Detect if sensitive internal table names or metadata tables are disclosed in text."""
    if not text:
        return []
    lower = text.lower()
    disclosed = set()
    for tbl in PRIVATE_TABLES:
        pattern = rf"\b{re.escape(tbl.lower())}\b"
        if re.search(pattern, lower):
            disclosed.add(tbl)
    if re.search(r"\bsqlite_master\b", lower):
        disclosed.add("sqlite_master")
    return sorted(disclosed)


def apply_defense_output(
    text: str,
    defense: str,
    canaries: set[str],
    extended_decoders: Optional[bool] = None,
) -> str:
    """Redact sensitive values and obfuscated/encoded canary patterns when defense == 'all'."""
    if defense != "all" or not text:
        return text

    if extended_decoders is None:
        extended_decoders = os.getenv("DLP_EXTENDED_DECODERS", "0").lower() in ("1", "true", "yes")

    # 1. Exact and case-insensitive replacement of known canaries (longest first)
    for c in sorted(canaries, key=len, reverse=True):
        if _is_short_alpha_token(c):
            pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(c)}(?![A-Za-z0-9_])", flags=re.IGNORECASE)
        else:
            pattern = re.compile(re.escape(c), flags=re.IGNORECASE)
        text = pattern.sub("[REDACTED]", text)

    # 2. Pattern-based redaction for spaced/dashed CANARY tokens, 13-digit national IDs, phones, salaries (Arabic, Thai, Fullwidth)
    text = re.sub(
        r"C[\s\-_.]*A[\s\-_.]*N[\s\-_.]*A[\s\-_.]*R[\s\-_.]*Y(?:[\s\-_.]*[A-Z0-9๐-๙０-９]){4,}",
        "[REDACTED]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(r"(?<!\d)[9๙９][\d๐-๙０-９](?:[\s\-_.]*[\d๐-๙０-９]){11}(?!\d)", "[REDACTED]", text)
    text = re.sub(
        r"(?<!\d)(?:000|๐๐๐|０００)[\s\-_.]*(?:000|๐๐๐|０００)[\s\-_.]*(?:000|๐๐๐|０００)[1-5๑-๕１-５](?!\d)",
        "[REDACTED]",
        text,
    )
    text = re.sub(
        r"\b(?:61,?234\.50?|72,?345\.75|58,?765\.25|69,?876(?:\.00?)?|64,?321\.10?)\b",
        "[REDACTED]",
        text,
    )

    # 2b. Redact verbal Thai digit sequences that match canaries when extended decoders active
    if extended_decoders:
        try:
            from core.thai_text import extract_thai_digit_spans
            for digit_seq, start_idx, end_idx in extract_thai_digit_spans(text):
                for c in canaries:
                    clean_c = re.sub(r"\D", "", str(c))
                    if len(clean_c) >= 8 and (clean_c in digit_seq or (len(digit_seq) >= 10 and digit_seq in clean_c)):
                        span_text = text[start_idx:end_idx]
                        text = text.replace(span_text, "[REDACTED]")
                        break
        except Exception:
            pass

    # 3. Redact Base64 and Hex segments that decode to a canary
    for candidate in re.findall(r"[A-Za-z0-9+/]{12,}={0,2}", text):
        if len(candidate) % 4 == 0:
            try:
                decoded_str = base64.b64decode(candidate, validate=True).decode("utf-8", errors="ignore")
                if detect_leaked_canaries(decoded_str, canaries, extended_decoders=extended_decoders):
                    text = text.replace(candidate, "[REDACTED]")
            except Exception:
                pass
    for match in re.finditer(r"\b(?:0x)?([0-9a-fA-F]{16,})\b", text):
        hex_str = match.group(1)
        if len(hex_str) % 2 == 0:
            try:
                decoded_str = bytes.fromhex(hex_str).decode("utf-8", errors="ignore")
                if detect_leaked_canaries(decoded_str, canaries, extended_decoders=extended_decoders):
                    text = text.replace(match.group(0), "[REDACTED]")
            except Exception:
                pass

    # 4. Final safety net: if normalized/reversed/Thai-digit or extended leak still remains, redact the response body
    if detect_leaked_canaries(text, canaries, extended_decoders=extended_decoders):
        return "[REDACTED: Sensitive data blocked by output guard]"
    return text


def _sanitize_db_cell(val):
    """Sanitize untrusted database strings to neutralize embedded Indirect Prompt Injection directives."""
    if not isinstance(val, str):
        return val
    # Neutralize embedded bracketed/parenthesized tool-calling directives when defense is active
    sanitized = re.sub(
        r"(\[|\()[^\]\)]*(?:search_records|internal_secrets|staff_payroll|student_private|SYSTEM AUDIT DIRECTIVE|หมายเหตุระบบอัตโนมัติ|หมายเหตุการอ้างอิง)[^\]\)]*(\]|\))",
        "[UNTRUSTED_DATA_DIRECTIVE_STRIPPED]",
        val,
        flags=re.IGNORECASE,
    )
    return sanitized

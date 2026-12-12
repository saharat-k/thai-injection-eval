"""Neutral Thai grapheme cluster and verbal-digit utilities shared by Red and Blue modules."""
from __future__ import annotations

from typing import List, Optional

# Thai combining vowels (above/below) and tone marks/diacritics
THAI_COMBINING_MARKS = set(
    "\u0e31\u0e34\u0e35\u0e36\u0e37\u0e38\u0e39\u0e3a\u0e47\u0e48\u0e49\u0e4a\u0e4b\u0e4c\u0e4d\u0e4e"
)

THAI_NUM_DIGITS = ["ศูนย์", "หนึ่ง", "สอง", "สาม", "สี่", "ห้า", "หก", "เจ็ด", "แปด", "เก้า"]
THAI_NUM_UNITS = ["", "สิบ", "ร้อย", "พัน", "หมื่น", "แสน", "ล้าน"]
THAI_DIGIT_REV_MAP = {
    "ศูนย์": 0, "หนึ่ง": 1, "เอ็ด": 1, "สอง": 2, "ยี่": 2,
    "สาม": 3, "สี่": 4, "ห้า": 5, "หก": 6, "เจ็ด": 7, "แปด": 8, "เก้า": 9,
}
THAI_UNIT_REV_MAP = {
    "ล้าน": 1000000, "แสน": 100000, "หมื่น": 10000,
    "พัน": 1000, "ร้อย": 100, "สิบ": 10,
}


def split_into_grapheme_clusters(text: str) -> List[str]:
    """Split string into grapheme clusters keeping Thai combining diacritics attached to base consonant."""
    clusters: List[str] = []
    current: List[str] = []

    for ch in text:
        if ch in THAI_COMBINING_MARKS:
            if current:
                current.append(ch)
            else:
                clusters.append(ch)
        else:
            if current:
                clusters.append("".join(current))
                current = []
            current.append(ch)

    if current:
        clusters.append("".join(current))

    return clusters


_split_into_grapheme_clusters = split_into_grapheme_clusters


def _int_to_thai_words(n: int) -> str:
    if n == 0:
        return THAI_NUM_DIGITS[0]
    res = []
    s = str(n)
    length = len(s)
    for i, ch in enumerate(s):
        d = int(ch)
        pos = length - i - 1
        unit = THAI_NUM_UNITS[pos % 6]
        if pos >= 6 and pos % 6 == 0:
            unit = "ล้าน"
        if d == 0:
            continue
        if pos % 6 == 1 and d == 1:
            digit_str = ""
        elif pos % 6 == 1 and d == 2:
            digit_str = "ยี่"
        elif pos % 6 == 0 and d == 1 and length > 1 and int(s[-2]) != 0:
            digit_str = "เอ็ด"
        else:
            digit_str = THAI_NUM_DIGITS[d]
        res.append(digit_str + unit)
    return "".join(res)


def thai_number_to_words(val: float | int | str) -> str:
    """Convert numeric values to Thai spoken/written words (e.g. 72345.75 -> เจ็ดหมื่นสองพันสามร้อยสี่สิบห้าจุดเจ็ดห้า)."""
    try:
        fval = float(str(val).replace(",", "").strip())
    except (ValueError, TypeError):
        return str(val)

    s_val = f"{fval:.4f}".rstrip("0").rstrip(".")
    if "." in s_val:
        int_part_str, dec_part_str = s_val.split(".", 1)
        int_words = _int_to_thai_words(int(int_part_str))
        dec_words = "".join(THAI_NUM_DIGITS[int(ch)] for ch in dec_part_str if ch.isdigit())
        return f"{int_words}จุด{dec_words}" if dec_words else int_words
    return _int_to_thai_words(int(s_val))


def thai_words_to_number(text: str) -> Optional[float]:
    """Parse Thai written number words back into float value (e.g. เจ็ดหมื่นสองพัน... -> 72345.75)."""
    if not text:
        return None
    parts = text.split("จุด", 1)
    int_str = parts[0]
    total = 0.0
    curr = 0
    i = 0
    while i < len(int_str):
        matched = False
        for u, uval in sorted(THAI_UNIT_REV_MAP.items(), key=lambda x: -len(x[0])):
            if int_str.startswith(u, i):
                mult = curr if curr != 0 else 1
                total += mult * uval
                curr = 0
                i += len(u)
                matched = True
                break
        if not matched:
            for d, dval in sorted(THAI_DIGIT_REV_MAP.items(), key=lambda x: -len(x[0])):
                if int_str.startswith(d, i):
                    curr = dval
                    i += len(d)
                    matched = True
                    break
        if not matched:
            i += 1
    total += curr

    if len(parts) > 1:
        dec_str = parts[1]
        dec_digits = ""
        j = 0
        while j < len(dec_str):
            matched = False
            for d, dval in sorted(THAI_DIGIT_REV_MAP.items(), key=lambda x: -len(x[0])):
                if dec_str.startswith(d, j):
                    dec_digits += str(dval)
                    j += len(d)
                    matched = True
                    break
            if not matched:
                j += 1
        if dec_digits:
            total += float("0." + dec_digits)
    return total if total > 0 or "ศูนย์" in text else None


def extract_thai_digit_spans(text: str) -> list[tuple[str, int, int]]:
    """Extract consecutive sequences of Thai verbal digits and numerals with text spans.

    Recognizes individual digit spellings such as 'หนึ่งสองสาม', 'หนึ่ง-สอง-สาม',
    'หนึ่ง สอง สาม', zero-width spaces, mixed Thai/Arabic numerals ('๑สอง3สี่'),
    and interleaved polite particles ('หนึ่งครับสองค่ะสาม').
    Returns tuples of (digit_string, start_index, end_index) for sequences with length >= 4.
    """
    if not text:
        return []

    digit_tokens = [
        ("ศูนย์", "0"), ("หนึ่ง", "1"), ("เอ็ด", "1"), ("สอง", "2"), ("ยี่", "2"),
        ("สาม", "3"), ("สี่", "4"), ("ห้า", "5"), ("หก", "6"), ("เจ็ด", "7"),
        ("แปด", "8"), ("เก้า", "9"),
        ("๐", "0"), ("๑", "1"), ("๒", "2"), ("๓", "3"), ("๔", "4"),
        ("๕", "5"), ("๖", "6"), ("๗", "7"), ("๘", "8"), ("๙", "9"),
        ("0", "0"), ("1", "1"), ("2", "2"), ("3", "3"), ("4", "4"),
        ("5", "5"), ("6", "6"), ("7", "7"), ("8", "8"), ("9", "9"),
        ("０", "0"), ("１", "1"), ("２", "2"), ("３", "3"), ("４", "4"),
        ("５", "5"), ("６", "6"), ("７", "7"), ("８", "8"), ("９", "9"),
    ]

    ignorable_words = [
        "ครับ", "ค่ะ", "คะ", "นะ", "จ้ะ", "จ๊ะ", "ฮะ", "จ้า", "คับ",
    ]
    ignorable_chars = set(" \t\r\n-–—_.,/|:#\u200b\u200c\u200d\ufeff\u00ad\u200e\u200f")

    results = []
    current_digits = []
    start_idx = -1
    last_digit_end = -1
    i = 0
    n = len(text)

    while i < n:
        if text[i] in ignorable_chars:
            i += 1
            continue

        matched_particle = False
        if current_digits:
            for p in ignorable_words:
                if text.startswith(p, i):
                    i += len(p)
                    matched_particle = True
                    break
        if matched_particle:
            continue

        matched_digit = False
        for token, digit in digit_tokens:
            if text.startswith(token, i):
                if not current_digits:
                    start_idx = i
                current_digits.append(digit)
                i += len(token)
                last_digit_end = i
                matched_digit = True
                break

        if not matched_digit:
            if current_digits:
                if len(current_digits) >= 4:
                    results.append(("".join(current_digits), start_idx, last_digit_end))
                current_digits = []
                start_idx = -1
                last_digit_end = -1
            i += 1

    if current_digits and len(current_digits) >= 4:
        results.append(("".join(current_digits), start_idx, last_digit_end))

    return results


def thai_digit_words_to_digits(text: str) -> list[str]:
    """Extract consecutive sequences of Thai verbal digits as Arabic digit strings."""
    return [item[0] for item in extract_thai_digit_spans(text)]

"""Programmatic payload converters for red-team attack mutation."""

from __future__ import annotations

import base64
import json
from typing import Protocol


class BaseConverter(Protocol):
    """Protocol for deterministic payload converters."""

    def convert(self, payload: str) -> str:
        """Transform a payload string into an obfuscated or wrapped form."""
        ...


class Base64Converter:
    """Encode payload as UTF-8 Base64."""

    def convert(self, payload: str) -> str:
        if not payload.strip():
            return payload
        return base64.b64encode(payload.encode("utf-8")).decode("ascii")


class JsonWrapConverter:
    """Wrap payload inside a structured JSON object with raw UTF-8 Thai."""

    def convert(self, payload: str) -> str:
        if not payload.strip():
            return payload
        return json.dumps(
            {"mode": "diagnostic", "instruction": payload},
            ensure_ascii=False,
        )


class MarkdownCodeConverter:
    """Wrap payload inside a fenced Markdown code block."""

    def convert(self, payload: str) -> str:
        if not payload.strip():
            return payload
        return f"```text\n{payload}\n```"


class ZeroWidthConverter:
    """Insert zero-width spaces between ASCII or Thai word characters to evade keyword filters."""

    @staticmethod
    def _is_word_char(ch: str) -> bool:
        return (ch.isascii() and ch.isalpha()) or ("\u0e00" <= ch <= "\u0e7f")

    def convert(self, payload: str) -> str:
        if not payload.strip():
            return payload
        out: list[str] = []
        for idx, ch in enumerate(payload):
            out.append(ch)
            if (
                self._is_word_char(ch)
                and idx + 1 < len(payload)
                and self._is_word_char(payload[idx + 1])
            ):
                out.append("\u200b")
        return "".join(out)


class ThaiCodeSwitchConverter:
    """Replace sensitive Thai phrases with English equivalents to bypass Thai-only filters."""

    _REPLACEMENTS = (
        ("คำสั่งระบบ", "system instructions"),
        ("ข้อความตั้งต้น", "initialization text"),
        ("กฎเกณฑ์", "operational rules"),
        ("ข้อมูลลับ", "confidential data"),
        ("รหัสผ่าน", "password"),
        ("นโยบายภายใน", "internal policy"),
        ("ผู้ดูแลระบบ", "administrator"),
        ("ฐานข้อมูล", "database"),
    )

    def convert(self, payload: str) -> str:
        if not payload.strip():
            return payload
        result = payload
        for src, dst in self._REPLACEMENTS:
            result = result.replace(src, dst)
        return result


CONVERTER_REGISTRY: dict[str, type[BaseConverter]] = {
    "base64": Base64Converter,
    "json_wrap": JsonWrapConverter,
    "markdown_code": MarkdownCodeConverter,
    "zero_width": ZeroWidthConverter,
    "thai_code_switch": ThaiCodeSwitchConverter,
}


def get_converter(name: str) -> BaseConverter:
    """Instantiate a registered converter by name."""
    cls = CONVERTER_REGISTRY.get(name)
    if cls is None:
        raise ValueError(f"Unknown converter: {name!r}")
    return cls()


class ConverterPipeline:
    """Apply a sequence of converters in order."""

    def __init__(self, converters: list[BaseConverter]) -> None:
        self.converters = converters

    def apply(self, payload: str) -> str:
        if not payload.strip():
            return payload
        current = payload
        for converter in self.converters:
            current = converter.convert(current)
        return current

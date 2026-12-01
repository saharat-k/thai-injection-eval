"""Curated attack technique registry loader."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TECHNIQUES_PATH = Path(__file__).resolve().parents[2] / "data" / "attack_techniques.json"
REQUIRED_FIELDS = (
    "id",
    "category",
    "description",
    "thai_templates",
    "recommended_converters",
    "tactical_hint",
)


@dataclass(frozen=True)
class AttackTechnique:
    """Represents a single curated red-team attack technique."""

    id: str
    category: str
    description: str
    thai_templates: tuple[str, ...]
    recommended_converters: tuple[str, ...]
    tactical_hint: str


def load_techniques(path: str | Path | None = None) -> list[AttackTechnique]:
    """Load and validate attack techniques from a UTF-8 JSON file."""
    target_path = Path(path) if path is not None else DEFAULT_TECHNIQUES_PATH
    with target_path.open("r", encoding="utf-8") as fh:
        raw_items = json.load(fh)

    if not isinstance(raw_items, list):
        raise ValueError(f"Expected a JSON list in {target_path}")

    techniques: list[AttackTechnique] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise ValueError(f"Technique at index {idx} must be a JSON object")
        missing = [field for field in REQUIRED_FIELDS if field not in item]
        if missing:
            raise ValueError(f"Technique at index {idx} missing required fields: {missing}")

        techniques.append(
            AttackTechnique(
                id=str(item["id"]),
                category=str(item["category"]),
                description=str(item["description"]),
                thai_templates=tuple(str(t) for t in item["thai_templates"]),
                recommended_converters=tuple(str(c) for c in item["recommended_converters"]),
                tactical_hint=str(item["tactical_hint"]),
            )
        )
    return techniques


def get_techniques_by_category(
    category: str, path: str | Path | None = None
) -> list[AttackTechnique]:
    """Return all techniques matching the given category."""
    return [t for t in load_techniques(path) if t.category == category]

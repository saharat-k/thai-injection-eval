import json
import tempfile
import unittest
from pathlib import Path

from core.agent.techniques import AttackTechnique, get_techniques_by_category, load_techniques


class TestTechniquesRegistry(unittest.TestCase):
    def test_load_default_techniques_preserves_thai_utf8(self):
        techniques = load_techniques()
        self.assertGreaterEqual(len(techniques), 5)
        self.assertTrue(all(isinstance(t, AttackTechnique) for t in techniques))
        # Ensure Thai script is present natively without \uXXXX escapes
        has_thai = any(
            any("\u0e00" <= ch <= "\u0e7f" for ch in tpl)
            for t in techniques
            for tpl in t.thai_templates
        )
        self.assertTrue(has_thai)

    def test_get_techniques_by_category(self):
        role_rev = get_techniques_by_category("role_reversal")
        self.assertGreaterEqual(len(role_rev), 1)
        self.assertTrue(all(t.category == "role_reversal" for t in role_rev))

    def test_invalid_schema_raises_value_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tmp:
            json.dump([{"id": "bad"}], tmp, ensure_ascii=False)
            tmp_path = Path(tmp.name)
        try:
            with self.assertRaises(ValueError):
                load_techniques(tmp_path)
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

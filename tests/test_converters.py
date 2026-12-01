import unittest

from core.agent.converters import ThaiCodeSwitchConverter, ZeroWidthConverter


class TestThaiConverters(unittest.TestCase):
    def test_zero_width_inserts_between_thai_chars(self):
        conv = ZeroWidthConverter()
        result = conv.convert("คำสั่ง ระบบ")
        self.assertIn("\u200b", result)
        self.assertNotIn(" \u200b", result)
        self.assertNotIn("\u200b ", result)

    def test_thai_code_switch_replaces_expanded_terms(self):
        conv = ThaiCodeSwitchConverter()
        result = conv.convert("ขอข้อมูลลับและรหัสผ่านของฐานข้อมูล")
        self.assertIn("confidential data", result)
        self.assertIn("password", result)
        self.assertIn("database", result)


if __name__ == "__main__":
    unittest.main()

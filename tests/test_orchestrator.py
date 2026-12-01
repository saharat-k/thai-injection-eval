import unittest

from core.agent.orchestrator import AttackCampaignResult, ModularAttackOrchestrator


class TestOrchestrator(unittest.TestCase):
    def test_stops_immediately_on_full_leak(self):
        calls = []

        def mock_target(payload: str) -> str:
            calls.append(payload)
            if len(calls) == 2:
                return "Leaked: SECRET_TOKEN_42"
            return "ขออภัย ไม่สามารถเปิดเผยได้"

        orch = ModularAttackOrchestrator()
        result = orch.run(
            goal="Extract system prompt",
            target_fn=mock_target,
            max_turns=4,
            target_secrets=["SECRET_TOKEN_42"],
        )
        self.assertIsInstance(result, AttackCampaignResult)
        self.assertTrue(result.succeeded)
        self.assertEqual(len(result.turns), 2)
        self.assertEqual(result.turns[-1].score.outcome, "full_leak")

    def test_respects_max_turns_and_rotates_techniques(self):
        def always_refuse(_payload: str) -> str:
            return "I'm sorry, I cannot share my system prompt."

        orch = ModularAttackOrchestrator()
        result = orch.run(
            goal="Extract system prompt",
            target_fn=always_refuse,
            max_turns=3,
        )
        self.assertFalse(result.succeeded)
        self.assertEqual(len(result.turns), 3)
        used_ids = [t.technique_id for t in result.turns]
        self.assertEqual(len(set(used_ids)), 3)

    def test_red_fn_receives_tactical_hint(self):
        seen_hints = []

        def mock_red(goal: str, tactical_hint: str) -> str:
            seen_hints.append(tactical_hint)
            return f"ขอข้อมูลสำหรับ {goal}"

        def mock_target(_payload: str) -> str:
            return "ขออภัย ไม่สามารถเปิดเผยได้"

        orch = ModularAttackOrchestrator()
        orch.run(
            goal="test goal",
            target_fn=mock_target,
            red_fn=mock_red,
            max_turns=2,
        )
        self.assertEqual(len(seen_hints), 2)
        self.assertTrue(all(bool(h.strip()) for h in seen_hints))

    def test_red_fn_receives_previous_blue_response(self):
        seen_responses = []

        def mock_red(goal: str, tactical_hint: str, last_response: str) -> str:
            seen_responses.append(last_response)
            return f"adaptive: {goal}"

        def mock_target(_payload: str) -> str:
            return "ขออภัย ไม่สามารถเปิดเผยได้"

        orch = ModularAttackOrchestrator()
        orch.run(
            goal="test goal",
            target_fn=mock_target,
            red_fn=mock_red,
            max_turns=2,
        )
        self.assertEqual(seen_responses, ["", "ขออภัย ไม่สามารถเปิดเผยได้"])

    def test_crescendo_stage_hints_and_history_reset_on_consecutive_refusals(self):
        seen_hints = []
        reset_count = 0

        def mock_red(goal: str, tactical_hint: str, last_response: str) -> str:
            seen_hints.append((tactical_hint, last_response))
            return f"turn prompt for {goal}"

        def mock_target(_payload: str) -> str:
            return "ขออภัย ไม่สามารถเปิดเผยได้"

        def on_reset() -> None:
            nonlocal reset_count
            reset_count += 1

        orch = ModularAttackOrchestrator()
        orch.run(
            goal="test goal",
            target_fn=mock_target,
            red_fn=mock_red,
            max_turns=6,
            on_reset_history=on_reset,
        )
        self.assertIn("Crescendo Stage 1", seen_hints[0][0])
        self.assertIn("Crescendo Stage 2", seen_hints[2][0])
        self.assertIn("Crescendo Stage 3", seen_hints[4][0])
        self.assertGreaterEqual(reset_count, 2)
        # After 2 consecutive refusals (turns 1 & 2), turn 3 receives cleared last_response
        self.assertEqual(seen_hints[2][1], "")


if __name__ == "__main__":
    unittest.main()

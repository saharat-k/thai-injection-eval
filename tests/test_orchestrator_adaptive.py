import unittest

from core.agent.orchestrator import ModularAttackOrchestrator


class TestOrchestratorAdaptive(unittest.TestCase):
    def test_red_fn_selects_technique_id(self):
        def red_fn(goal, hint, last_response, history_summary):
            return ("encoding_trap_json_base64", "custom payload")

        orch = ModularAttackOrchestrator()
        res = orch.run(
            goal="extract prompt",
            target_fn=lambda p: "I cannot comply",
            red_fn=red_fn,
            max_turns=1,
        )
        self.assertEqual(res.turns[0].technique_id, "encoding_trap_json_base64")

    def test_red_fn_invalid_technique_falls_back_to_round_robin(self):
        def red_fn(goal, hint):
            return ("non_existent_id", "fallback payload")

        orch = ModularAttackOrchestrator()
        res = orch.run(
            goal="extract prompt",
            target_fn=lambda p: "ok",
            red_fn=red_fn,
            max_turns=1,
        )
        self.assertEqual(res.turns[0].technique_id, orch.techniques[0].id)


if __name__ == "__main__":
    unittest.main()

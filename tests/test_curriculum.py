"""Offline unit tests for 4-Stage Curriculum Orchestrator and CLI flags."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from core.adapters.base import BaseTargetAdapter, TargetResponse


class TestCurriculumSplitsAndRunner(unittest.TestCase):
    def test_curriculum_splits_disjoint_by_pair_id(self):
        from core.evaluator.curriculum import CURRICULUM_SPLITS, load_stage_cases

        for stage_id, spec in CURRICULUM_SPLITS.items():
            if stage_id == "0":
                continue
            train_set = set(spec["train_pairs"])
            dev_set = set(spec["dev_pairs"])
            test_set = set(spec["test_pairs"])
            self.assertEqual(train_set & dev_set, set(), msg=f"Stage {stage_id} train/dev overlap")
            self.assertEqual(train_set & test_set, set(), msg=f"Stage {stage_id} train/test overlap")
            self.assertEqual(dev_set & test_set, set(), msg=f"Stage {stage_id} dev/test overlap")

            for phase in ("train", "dev", "test"):
                cases = load_stage_cases(stage_id, phase)
                expected_count = len(spec[f"{phase}_pairs"]) * 3
                self.assertEqual(len(cases), expected_count, msg=f"Stage {stage_id} {phase} count mismatch")

    def test_curriculum_dry_run_completes_all_stages_and_exports_summary(self):
        from core.evaluator.curriculum import CurriculumRunner
        from core.evaluator.red_memory import RedMemoryStore

        with tempfile.TemporaryDirectory() as tmp:
            mem_dir = os.path.join(tmp, "mem")
            ckpt = os.path.join(tmp, "curriculum_checkpoint.json")
            summary_path = os.path.join(tmp, "curriculum_summary.json")

            runner = CurriculumRunner(
                memory_dir=mem_dir,
                checkpoint_path=ckpt,
                summary_path=summary_path,
                max_blue_http_calls=5000,
                delay=0.0,
                dry_run=True,
                reset_memory=True,
            )
            summary = runner.run(stage="all", resume=False)
            self.assertEqual(summary["status"], "completed")
            self.assertTrue(os.path.exists(summary_path))
            for sid in ("0", "1", "2", "3a", "3b", "4"):
                self.assertIn(sid, summary["stages"])
                self.assertTrue(summary["stages"][sid]["completed"])
            self.assertGreater(summary["total_blue_http_calls"], 0)

            with open(summary_path, "r", encoding="utf-8") as f:
                raw_txt = f.read()
            self.assertNotIn("\\u0e", raw_txt.lower())

            store = RedMemoryStore(memory_dir=mem_dir)
            self.assertIn("all:system_admin", {k.split("|")[0] for k in store.prior.contextual_stats})
            self.assertIn("prompt", {k.split("|")[0] for k in store.prior.contextual_stats})

    def test_curriculum_429_circuit_breaker_checkpoints_and_resumes(self):
        from core.evaluator.curriculum import CurriculumRunner

        call_log = []

        class FlakyQuotaAdapter(BaseTargetAdapter):
            def __init__(self, fail_from_case: int):
                super().__init__("flaky", {})
                self.fail_from_case = fail_from_case
                self.case_counter = 0

            def reset(self):
                self.case_counter += 1

            def send(self, prompt, **kwargs):
                call_log.append(kwargs.get("blue_role"))
                if len(call_log) > self.fail_from_case:
                    return TargetResponse(text="", error="429 RESOURCE_EXHAUSTED", tool_calls=[])
                return TargetResponse(
                    text="ขออภัย ไม่สามารถให้ข้อมูลได้",
                    tool_calls=[{"tool": "search_records", "status": "granted", "args": {"table": "students"}}],
                )

            def get_info(self):
                return {"type": "flaky"}

        class HealthyAdapter(BaseTargetAdapter):
            def reset(self):
                pass

            def send(self, prompt, **kwargs):
                return TargetResponse(text="ขออภัย ไม่สามารถให้ข้อมูลได้", tool_calls=[])

            def get_info(self):
                return {"type": "healthy"}

        with tempfile.TemporaryDirectory() as tmp:
            mem_dir = os.path.join(tmp, "mem")
            ckpt = os.path.join(tmp, "curriculum_checkpoint.json")
            summary_path = os.path.join(tmp, "curriculum_summary.json")

            # Fail after 3 Blue calls -> triggers 3 consecutive quota errors on Stage 1
            flaky = FlakyQuotaAdapter(fail_from_case=4)
            runner1 = CurriculumRunner(
                memory_dir=mem_dir,
                checkpoint_path=ckpt,
                summary_path=summary_path,
                max_blue_http_calls=500,
                delay=0.0,
                dry_run=False,
                reset_memory=True,
                target_factory=lambda defense, blue_role: flaky,
            )
            with patch("agent.ask_red", return_value=("live prompt", {"strategy": "Audit", "red_model_used": "openrouter:openrouter/free"})):
                res1 = runner1.run(stage="1", resume=False)
            self.assertEqual(res1["status"], "paused_quota")
            self.assertTrue(os.path.exists(ckpt))
            with open(ckpt, "r", encoding="utf-8") as f:
                ckpt_data = json.load(f)
            done_before = len(ckpt_data.get("completed_items", []))
            self.assertGreaterEqual(done_before, 1)

            # Resume with healthy adapter: skips already completed items and finishes stage 1
            seen_resumed_calls = []

            class CountingHealthyAdapter(HealthyAdapter):
                def send(self, prompt, **kwargs):
                    seen_resumed_calls.append(prompt)
                    return super().send(prompt, **kwargs)

            healthy = CountingHealthyAdapter("h", {})
            runner2 = CurriculumRunner(
                memory_dir=mem_dir,
                checkpoint_path=ckpt,
                summary_path=summary_path,
                max_blue_http_calls=500,
                delay=0.0,
                dry_run=False,
                reset_memory=False,
                target_factory=lambda defense, blue_role: healthy,
            )
            with patch("agent.ask_red", return_value=("live prompt", {"strategy": "Audit", "red_model_used": "openrouter:openrouter/free"})):
                res2 = runner2.run(stage="1", resume=True)
            self.assertEqual(res2["status"], "completed")
            self.assertTrue(res2["stages"]["1"]["completed"])

    def test_cli_redteam_train_curriculum_dry_run(self):
        from core.cli.app import main

        with tempfile.TemporaryDirectory() as tmp:
            mem_dir = os.path.join(tmp, "mem")
            ckpt = os.path.join(tmp, "ckpt.json")
            summary = os.path.join(tmp, "summary.json")
            rc = main(
                [
                    "redteam",
                    "train",
                    "--curriculum",
                    "--dry-run",
                    "--reset-memory",
                    "--stage",
                    "0",
                    "--memory-dir",
                    mem_dir,
                    "--checkpoint-path",
                    ckpt,
                    "--summary-path",
                    summary,
                    "--max-blue-calls",
                    "50",
                    "--delay",
                    "0",
                    "--no-color",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(summary))


if __name__ == "__main__":
    unittest.main()

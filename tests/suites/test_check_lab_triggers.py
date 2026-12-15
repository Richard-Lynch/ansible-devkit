#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for check_lab_triggers.py (LABTRIGGER-01).

Run:  uv run tests/suites/test_check_lab_triggers.py   (from the repo root)

Both directions: a pull_request workflow on `[self-hosted, lab]` must FAIL, and the near-miss, the
same job in a workflow triggered only by push to main, must PASS. Every case runs the checker as a
subprocess against its own temporary repository with its own devkit.toml, as `devkit check` does.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from _paths import CHECKS, ROOT  # tests/suites/_paths.py

SCRIPT = CHECKS / "check_lab_triggers.py"
CONFIG = """[lab_triggers]
privileged_labels = ["lab", "ansible"]
unprivileged_labels = ["isolated"]
baseline = "lab_triggers_baseline.json"
"""


class Repo:
    def __init__(self, case: unittest.TestCase, config: str = CONFIG) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="labtrigger_")
        case.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workflows = self.root / ".github" / "workflows"
        self.workflows.mkdir(parents=True)
        (self.root / "devkit.toml").write_text(config)
        self.baseline({})

    def baseline(self, entries: dict[str, str]) -> None:
        (self.root / "lab_triggers_baseline.json").write_text(
            json.dumps({"entries": {k: 1 for k in entries}, "reasons": entries})
        )

    def workflow(self, triggers: str, selector: str, name: str = "fixture.yml") -> None:
        (self.workflows / name).write_text(
            f"on: {triggers}\njobs:\n  test:\n    runs-on: {selector}\n    steps:\n      - run: true\n"
        )

    def run(self, *args: str) -> tuple[int, str]:
        env = {k: v for k, v in os.environ.items() if k != "DEVKIT_ROOT"}
        env["DEVKIT_ROOT"] = str(self.root)
        p = subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
            cwd=self.root,
        )
        return p.returncode, p.stdout + p.stderr


class LabTriggers(unittest.TestCase):
    def verdict(self, triggers: str, selector: str, config: str = CONFIG) -> int:
        repo = Repo(self, config)
        repo.workflow(triggers, selector)
        rc, out = repo.run()
        self.assertIn(rc, (0, 1), out)
        if rc == 1:
            self.assertIn("LABTRIGGER-01|.github/workflows/fixture.yml|test", out)
        return rc

    def test_fail_fixture_pull_request_on_lab(self) -> None:
        self.assertEqual(self.verdict("pull_request", "[self-hosted, lab]"), 1)

    def test_pass_near_miss_push_main_on_lab(self) -> None:
        self.assertEqual(self.verdict("{push: {branches: [main]}}", "[self-hosted, lab]"), 0)
        self.assertEqual(
            self.verdict("{push: {branches: [main], paths: ['x/**']}}", "[self-hosted, lab]"),
            0,
        )

    def test_every_non_push_trigger_fails(self) -> None:
        for trigger in (
            "pull_request",
            "workflow_dispatch",
            "workflow_run",
            "schedule",
            "pull_request_target",
            "workflow_call",
        ):
            with self.subTest(trigger=trigger):
                self.assertEqual(self.verdict(trigger, "[self-hosted, lab]"), 1)

    def test_only_main_branch_push_is_accepted(self) -> None:
        for trigger in (
            "push",
            "{push: {branches: [main, other]}}",
            "{push: {branches: ['*']}}",
            "{push: {branches: [main], tags: ['*']}}",
            "{push: {branches: [main], tags-ignore: ['*']}}",
            "{push: {branches: [main]}, workflow_dispatch: null}",
            "{push: {branches-ignore: [other]}}",
            "[push, pull_request]",
        ):
            with self.subTest(trigger=trigger):
                self.assertEqual(self.verdict(trigger, "lab"), 1)

    def test_main_branch_is_configurable(self) -> None:
        config = CONFIG + 'main_branch = "trunk"\n'
        self.assertEqual(self.verdict("{push: {branches: [trunk]}}", "lab", config), 0)
        self.assertEqual(self.verdict("{push: {branches: [main]}}", "lab", config), 1)

    def test_unprivileged_and_hosted_pass_under_pull_request(self) -> None:
        for selector in (
            "[self-hosted, isolated]",
            "[self-hosted, Isolated]",
            "ubuntu-latest",
            "[ubuntu-24.04]",
            "{group: isolated}",
            "{group: isolated, labels: [self-hosted]}",
            "{group: Default, labels: [self-hosted, isolated]}",
            "{group: production, labels: isolated}",
        ):
            with self.subTest(selector=selector):
                self.assertEqual(self.verdict("pull_request", selector), 0)

    def test_shared_or_unknown_self_hosted_labels_can_reach_lab(self) -> None:
        for selector in (
            "self-hosted",
            "[self-hosted, Linux, X64]",
            "ansible",
            "[self-hosted, other]",
            "{group: Default}",
            "{group: lab}",
            "{group: isolated, labels: [lab]}",
            "[self-hosted, isolated, lab]",
            "[]",
            "{group: isolated, extra: 1}",
            "{group: production, labels: ubuntu-latest}",
            "{group: production, labels: [ubuntu-latest]}",
        ):
            with self.subTest(selector=selector):
                self.assertEqual(self.verdict("pull_request", selector), 1)

    def test_no_config_fails_every_self_hosted_selection(self) -> None:
        self.assertEqual(self.verdict("pull_request", "[self-hosted, isolated]", ""), 1)
        self.assertEqual(self.verdict("pull_request", "ubuntu-latest", ""), 0)

    def test_hosted_labels_extend_from_fork_guard_config(self) -> None:
        self.assertEqual(self.verdict("pull_request", "ubuntu-8core", CONFIG), 1)
        config = CONFIG + '[workflow_fork_guard]\nhosted_labels = ["ubuntu-8core"]\n'
        self.assertEqual(self.verdict("pull_request", "ubuntu-8core", config), 0)

    def test_dynamic_selectors_fail_even_with_isolated_fallback(self) -> None:
        for selector in (
            "${{ vars.RUNNER }}",
            '${{ fromJSON(vars.CI_RUNS_ON || \'["self-hosted","isolated"]\') }}',
            "[self-hosted, '${{ matrix.runner }}']",
            "{group: '${{ vars.GROUP }}', labels: isolated}",
            "{group: isolated, labels: '${{ vars.L }}'}",
        ):
            with self.subTest(selector=selector):
                self.assertEqual(self.verdict("pull_request", selector), 1)

    def test_missing_runs_on_fails_and_reusable_call_is_skipped(self) -> None:
        repo = Repo(self)
        (repo.workflows / "a.yml").write_text(
            "on: pull_request\njobs:\n  call:\n    uses: ./.github/workflows/b.yml\n"
        )
        (repo.workflows / "b.yml").write_text(
            "on: workflow_call\njobs:\n  deploy:\n    runs-on: [self-hosted, lab]\n"
        )
        rc, out = repo.run()
        self.assertEqual(rc, 1, out)
        self.assertIn("LABTRIGGER-01|.github/workflows/b.yml|deploy", out)
        self.assertNotIn("a.yml|call", out)
        (repo.workflows / "b.yml").write_text("on: pull_request\njobs:\n  x:\n    steps: []\n")
        rc, out = repo.run()
        self.assertEqual(rc, 1, out)
        self.assertIn("b.yml|x", out)

    def test_local_callee_must_be_scanned(self) -> None:
        repo = Repo(self)
        caller = repo.workflows / "a.yml"
        caller.write_text("on: pull_request\njobs:\n  call:\n    uses: ./.github/workflows/b.yml\n")
        rc, out = repo.run(str(caller))
        self.assertEqual(rc, 1, out)
        self.assertIn("a.yml|call", out)
        (repo.workflows / "b.yml").write_text(
            "on: workflow_call\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        )
        self.assertEqual(repo.run()[0], 0)
        self.assertEqual(repo.run(str(caller))[0], 1)
        # A remote callee is judged in its own repository.
        caller.write_text(
            "on: pull_request\njobs:\n  call:\n    uses: o/r/.github/workflows/x.yml@v1.0.0\n"
        )
        self.assertEqual(repo.run(str(caller))[0], 0)

    def test_baseline_stale_and_unexplained(self) -> None:
        repo = Repo(self)
        repo.workflow("pull_request", "lab")
        key = "LABTRIGGER-01|.github/workflows/fixture.yml|test"
        repo.baseline({key: "being retargeted in a follow-up"})
        self.assertEqual(repo.run()[0], 0)
        self.assertEqual(repo.run("--no-baseline")[0], 1)
        repo.workflow("pull_request", "ubuntu-latest")
        rc, out = repo.run()
        self.assertEqual(rc, 1)
        self.assertIn("STALE", out)
        repo.workflow("pull_request", "lab")
        for reason in (" ", None, [], {}, 1):
            with self.subTest(reason=reason):
                (repo.root / "lab_triggers_baseline.json").write_text(
                    json.dumps({"entries": {key: 1}, "reasons": {key: reason}})
                )
                rc, out = repo.run()
                self.assertEqual(rc, 1)
                self.assertIn("UNEXPLAINED", out)

    def test_explicit_targets_outside_the_root(self) -> None:
        repo = Repo(self)
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        wf = Path(other.name) / "w.yml"
        wf.write_text("on: pull_request\njobs:\n  j:\n    runs-on: [self-hosted, lab]\n")
        rc, out = repo.run(other.name)
        self.assertEqual(rc, 1, out)
        self.assertIn(f"LABTRIGGER-01|{wf}|j", out)

    def test_fails_closed_never_clean(self) -> None:
        repo = Repo(self)
        self.assertEqual(repo.run()[0], 2)  # no workflow files
        self.assertEqual(repo.run(str(repo.root / "missing"))[0], 2)
        repo.workflow("{push: {branches: [main]}}", "lab")
        path = repo.workflows / "fixture.yml"
        path.write_text(path.read_text() + "on: pull_request\n")  # duplicate key hides a trigger
        self.assertEqual(repo.run()[0], 2)
        path.write_text("on: [pull_request\njobs: {")
        self.assertEqual(repo.run()[0], 2)
        path.write_text("on: pull_request\njobs: []\n")
        self.assertEqual(repo.run()[0], 2)
        bad = Repo(self, '[lab_triggers]\nprivileged_labels = "lab"\n')
        bad.workflow("pull_request", "lab")
        rc, out = bad.run()
        self.assertEqual(rc, 2, out)
        self.assertIn("privileged_labels", out)

    def test_list_rules_and_the_real_workflows(self) -> None:
        p = subprocess.run(
            [sys.executable, str(SCRIPT), "--list-rules"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(p.returncode, 0)
        self.assertTrue(p.stdout.startswith("LABTRIGGER-01"))
        env = {k: v for k, v in os.environ.items() if k != "DEVKIT_ROOT"}
        p = subprocess.run(
            [sys.executable, str(SCRIPT), str(ROOT / ".github" / "workflows")],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
            cwd=ROOT,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)

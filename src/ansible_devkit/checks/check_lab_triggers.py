#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""check_lab_triggers — a job that can reach a privileged self-hosted runner runs only on push to main.

WHY THIS EXISTS
    A self-hosted runner that can deploy (it holds, while a job runs, credentials scoped to the
    things it deploys, and it sits on a network that reaches them) must only ever run code that
    has already been reviewed and merged. The workflow's TRIGGER is what decides whose code a job
    runs: a `pull_request`, `workflow_dispatch`, `schedule`, `workflow_run` or tag push can each
    run a ref nobody merged. So a job that can land on such a runner belongs in a workflow whose
    ONLY trigger is a push to the main branch. A job-level `if:` cannot narrow that boundary: it
    is part of the code under review, and a branch can change it.

    This is DETECTION. Prevention is the platform's: a runner group that admits only named
    workflows, and an environment whose deployment branch is main only. Both layers are needed.

THE RULE (LABTRIGGER-01)
    A job whose `runs-on` can select a privileged runner requires a workflow whose `on:` is
    exactly `push` with `branches: [<main>]` (plus `paths`/`paths-ignore`; no tags, no
    `branches-ignore`, no other event). "Can select" is judged FAIL-CLOSED:

      * any expression (`${{ ... }}`) anywhere in `runs-on` — its value is decided at run time;
      * any label or `group:` in `[lab_triggers] privileged_labels`;
      * an empty list, a missing `runs-on`, a mapping with keys beyond `group`/`labels`;
      * any other self-hosted selection UNLESS it names a label or group in
        `[lab_triggers] unprivileged_labels` (a runner that holds no credential).

    Not capable: a selection whose every label is a GitHub-hosted one (the same allowlist as
    `workflow-fork-guard`, extended by `[workflow_fork_guard] hosted_labels`). Labels compare
    case-insensitively, as GitHub matches them. A job that only `uses:` a reusable workflow has
    no `runs-on`; a LOCAL callee is its own file and is judged under its own triggers
    (`workflow_call` is not push-to-main, so its privileged jobs are findings), and a call to a
    local callee that is not among the scanned files is itself a finding. A remote callee is
    judged in its own repository. A `group:` that is not unprivileged is self-hosted whatever
    its labels say: only an unprivileged label makes it safe.

CONFIGURATION (devkit.toml, every key optional)
    [lab_triggers]
    privileged_labels = ["lab"]        # labels / runner groups of a runner that can deploy
    unprivileged_labels = ["isolated"] # labels / runner groups of a self-hosted runner with no credential
    main_branch = "main"
    baseline = "path/to/baseline.json" # {"entries": {key: 1}, "reasons": {key: "why"}}

    With nothing configured, every self-hosted selection outside a push-to-main workflow is a
    finding: the safe reading when nothing says which runner is which.

BASELINE
    Optional. A finding is keyed `LABTRIGGER-01|<workflow path>|<job>`. A baselined finding passes
    only with a non-empty reason; an entry that no longer occurs fails (the baseline only
    shrinks). `--no-baseline` ignores it, for a gate that must hold with no exception.

USAGE
    devkit check lab-triggers [--no-baseline] [WORKFLOW_DIR_OR_FILE ...]   (default .github/workflows)
    devkit check lab-triggers --list-rules

Exit codes: 0 = clean, 1 = at least one finding (or a stale / unexplained baseline entry),
2 = usage, parse or config error (never "clean").
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _devkit_config  # noqa: E402

RULES = {
    "LABTRIGGER-01": "a job that can select a privileged self-hosted runner (a privileged label, "
    "an expression, or no unprivileged label) in a workflow not triggered ONLY by push to main",
}
TOOL = "check_lab_triggers"


def _load_config() -> tuple[Path, frozenset[str], frozenset[str], frozenset[str], str, str | None]:
    # The hosted allowlist has ONE home, workflow-fork-guard's, so the two checks can never
    # disagree about what "GitHub-hosted" means.
    from check_workflow_fork_guard import DEFAULT_HOSTED_LABELS

    cfg = _devkit_config.load()

    def lowered(key: str) -> frozenset[str]:
        return frozenset(label.strip().lower() for label in cfg.str_list(key, []))

    hosted = frozenset(label.lower() for label in DEFAULT_HOSTED_LABELS) | lowered(
        "workflow_fork_guard.hosted_labels"
    )
    baseline = cfg.get("lab_triggers.baseline", None)
    if baseline is not None and not isinstance(baseline, str):
        raise _devkit_config.ConfigError("`lab_triggers.baseline` must be a string")
    return (
        cfg.root,
        hosted,
        lowered("lab_triggers.privileged_labels"),
        lowered("lab_triggers.unprivileged_labels"),
        cfg.string("lab_triggers.main_branch", "main"),
        baseline,
    )


try:
    ROOT, HOSTED, PRIVILEGED, UNPRIVILEGED, MAIN_BRANCH, BASELINE = _load_config()
except _devkit_config.ConfigError as _exc:
    _devkit_config.fatal(TOOL, _exc)


class WorkflowLoader(yaml.SafeLoader):
    """YAML 1.1 reads a bare `on:` key as boolean True; keep it a string, and refuse duplicate
    keys (a second `on:` silently replacing the first is exactly how a trigger hides)."""


WorkflowLoader.yaml_implicit_resolvers = {
    key: [(tag, pattern) for tag, pattern in resolvers if tag != "tag:yaml.org,2002:bool"]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _unique_mapping(loader: WorkflowLoader, node: yaml.Node) -> dict[Any, Any]:
    if not isinstance(node, yaml.MappingNode):
        raise ValueError("expected a YAML mapping")
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if key in mapping:
            raise ValueError(f"duplicate YAML key: {key}")
        mapping[key] = loader.construct_object(value_node)
    return mapping


WorkflowLoader.add_constructor("tag:yaml.org,2002:map", _unique_mapping)


def main_only(events: Any) -> bool:
    """`on:` is exactly a push to the main branch (paths filters allowed, nothing else)."""
    if not isinstance(events, dict) or set(events) != {"push"}:
        return False
    push = events["push"]
    return (
        isinstance(push, dict)
        and push.get("branches") == [MAIN_BRANCH]
        and not set(push).difference({"branches", "paths", "paths-ignore"})
    )


def _dynamic(value: Any) -> bool:
    return not isinstance(value, str) or "${{" in value


def _labels_capable(labels: list[Any]) -> bool:
    if not labels or any(_dynamic(label) for label in labels):
        return True
    names = {label.strip().lower() for label in labels}
    if names & PRIVILEGED:
        return True
    if names <= HOSTED:
        return False
    return not names & UNPRIVILEGED


def lab_capable(selector: Any) -> bool:
    """Can this `runs-on` select a privileged runner? Anything not provably safe says yes."""
    if isinstance(selector, str):
        return _labels_capable([selector])
    if isinstance(selector, list):
        return _labels_capable(selector)
    if isinstance(selector, dict):
        if set(selector).difference({"group", "labels"}):
            return True
        group = selector.get("group")
        labels = selector.get("labels")
        if group is not None and _dynamic(group):
            return True
        group_name = group.strip().lower() if isinstance(group, str) else None
        if group_name in PRIVILEGED:
            return True
        label_list = [labels] if isinstance(labels, str) else labels
        if labels is not None:
            if not isinstance(label_list, list):
                return True
            if any(_dynamic(label) for label in label_list):
                return True
            if {label.strip().lower() for label in label_list} & PRIVILEGED:
                return True
        if group_name in UNPRIVILEGED:
            return False
        if label_list is None:
            return True
        if group is not None:
            # Any other runner group is self-hosted, and its runners may carry any label, even
            # one that reads as GitHub-hosted: only an unprivileged label makes it safe.
            names = {label.strip().lower() for label in label_list}
            return not names & UNPRIVILEGED
        return _labels_capable(label_list)
    return True


def _key_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def scan(files: list[Path]) -> list[str]:
    findings = []
    scanned = {f.resolve() for f in files}
    for path in files:
        workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=WorkflowLoader)
        if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
            raise ValueError(f"invalid workflow (no `jobs:` mapping): {path}")
        safe = main_only(workflow.get("on"))
        for job_name, job in workflow["jobs"].items():
            if not isinstance(job, dict):
                raise ValueError(f"{path}: job {job_name!r} is not a mapping")
            if "runs-on" not in job and "uses" in job:
                # A LOCAL callee is its own file, judged under its own triggers; it must be among
                # the scanned files, or its runner selection would go unchecked. A remote callee
                # is judged in its own repository.
                uses = str(job["uses"]).strip()
                if (
                    uses.startswith("./")
                    and (path.parent / Path(uses).name).resolve() not in scanned
                ):
                    findings.append(f"LABTRIGGER-01|{_key_path(path)}|{job_name}")
                continue
            if not safe and lab_capable(job.get("runs-on")):
                findings.append(f"LABTRIGGER-01|{_key_path(path)}|{job_name}")
    return findings


def _files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_dir():
            files += sorted([*target.glob("*.yml"), *target.glob("*.yaml")])
        elif target.is_file():
            files.append(target)
        else:
            raise ValueError(f"no such file or directory: {target}")
    if not files:
        raise ValueError("no workflow files found — refusing to report clean")
    return files


def _baseline(use: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    if not use or BASELINE is None:
        return {}, {}
    data = json.loads((ROOT / BASELINE).read_text(encoding="utf-8"))
    entries, reasons = data["entries"], data["reasons"]
    if not isinstance(entries, dict) or not isinstance(reasons, dict):
        raise ValueError("invalid baseline: `entries` and `reasons` must be mappings")
    if any(type(count) is not int or count != 1 for count in entries.values()):
        raise ValueError("invalid baseline: every entry must have count 1")
    return entries, reasons


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="devkit check lab-triggers", description=RULES["LABTRIGGER-01"]
    )
    parser.add_argument("targets", nargs="*", type=Path)
    parser.add_argument("--no-baseline", action="store_true", help="ignore lab_triggers.baseline")
    parser.add_argument("--list-rules", action="store_true")
    args = parser.parse_args(argv)
    if args.list_rules:
        for rule, description in RULES.items():
            print(f"{rule}  FAIL  {description}")
        return 0
    try:
        files = _files(args.targets or [ROOT / ".github" / "workflows"])
        findings = scan(files)
        entries, reasons = _baseline(not args.no_baseline)
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as error:
        print(f"{TOOL}: {error}", file=sys.stderr)
        return 2
    fresh = sorted(set(findings).difference(entries))
    stale = sorted(set(entries).difference(findings))
    unexplained = sorted(
        key for key in entries if not isinstance(reasons.get(key), str) or not reasons[key].strip()
    )
    for key in fresh:
        print(f"{key}: {RULES['LABTRIGGER-01']}")
    for key in stale:
        print(f"STALE baseline entry {key}: remove the fixed exception")
    for key in unexplained:
        print(f"UNEXPLAINED baseline entry {key}")
    print(
        f"{TOOL}: {len(fresh)} new, {len(stale)} stale, {len(unexplained)} unexplained "
        f"({len(findings) - len(fresh)} baselined) in {len(files)} workflow file(s)"
    )
    return int(bool(fresh or stale or unexplained))


if __name__ == "__main__":
    sys.exit(main())

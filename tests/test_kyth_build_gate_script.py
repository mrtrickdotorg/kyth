"""Execute build.yml's `gate` GitHub Script against a fake API.

The gate is inline JavaScript inside a workflow step. Nothing compiles or
imports it before the job runs, so a missing identifier ships green on every
path that does not reach it. That is how a fix once dropped `const branches`
while keeping `for (const branch of branches)`: push and workflow_run runs
stayed green, and only a scheduled run would have thrown ReferenceError.

This test slices the script out of the workflow and runs it in Node for each
event branch (schedule, push, workflow_run, workflow_dispatch, unknown) with
fake `context`, `github` and `core` objects. It fails on any thrown error and
on any wrong `ok`/`validated`/`head_sha`/`head_branch` output.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
NODE = shutil.which("node")

MAIN_SHA = "eb6e15cf" + "0" * 32
TESTING_SHA = "098843b2" + "0" * 32
OTHER_SHA = "f" * 40
VALIDATION_ID = 295109774
VALIDATION_WORKFLOW = {
    "id": VALIDATION_ID,
    "name": "Validation",
    "path": ".github/workflows/validation.yml",
    "state": "active",
}
CVE_WORKFLOW = {
    "id": 1,
    "name": "CVE Scan",
    "path": ".github/workflows/cve-scan.yml",
    "state": "active",
}


def gate_script() -> str:
    """Return the `gate` job's github-script body, dedented."""
    job = WORKFLOW.split("\n  gate:\n", 1)[1].split("\n  destination_gate:\n", 1)[0]
    lines = job.splitlines()
    start = lines.index("          script: |")
    body = []
    for line in lines[start + 1 :]:
        if line.strip() and not line.startswith("            "):
            break
        body.append(line[12:] if len(line) > 12 else "")
    return "\n".join(body).rstrip("\n")


HARNESS = r"""
'use strict';
const fs = require('node:fs');

const script = fs.readFileSync(process.argv[2], 'utf8');
const cases = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const realNow = Date.now;
const realSetTimeout = setTimeout;

function slicePage(items, page, perPage) {
  const start = (page - 1) * perPage;
  return items.slice(start, start + perPage);
}

function matches(run, params) {
  if (params.head_sha !== undefined && run.head_sha !== params.head_sha) return false;
  if (params.branch !== undefined && run.head_branch !== params.branch) return false;
  if (params.event !== undefined && run.event !== params.event) return false;
  if (params.status !== undefined && run.status !== params.status) return false;
  return true;
}

function makeApi(state, calls) {
  const rest = {
    repos: {
      getBranch: async ({ branch }) => {
        calls.push(['getBranch', branch]);
        const sha = state.tips[branch];
        if (!sha) throw new Error('no such branch: ' + branch);
        return { data: { commit: { sha } } };
      },
    },
    actions: {
      listRepoWorkflows: async ({ page = 1, per_page = 30 } = {}) => {
        calls.push(['listRepoWorkflows', page, per_page]);
        return { data: {
          total_count: state.workflows.length,
          workflows: slicePage(state.workflows, page, per_page),
        } };
      },
      listWorkflowRuns: async (params = {}) => {
        calls.push(['listWorkflowRuns', params.workflow_id, params.head_sha || null,
          params.branch || null, params.event || null]);
        const runs = state.runs.filter(
          (run) => run.workflow_id === params.workflow_id && matches(run, params));
        return { data: {
          total_count: runs.length,
          workflow_runs: slicePage(runs, params.page || 1, params.per_page || 30),
        } };
      },
      listWorkflowRunsForRepo: async (params = {}) => {
        calls.push(['listWorkflowRunsForRepo', params.head_sha || null,
          params.event || null, params.per_page || null]);
        const runs = state.runs.filter((run) => matches(run, params));
        return { data: {
          total_count: runs.length,
          workflow_runs: slicePage(runs, params.page || 1, params.per_page || 30),
        } };
      },
    },
  };
  // Same contract as actions/github-script: keep requesting pages until a
  // page comes back short.
  const paginate = async (call, params = {}) => {
    const perPage = params.per_page || 30;
    const collected = [];
    for (let page = 1; page <= 200; page += 1) {
      const { data } = await call({ ...params, page, per_page: perPage });
      const items = data.workflows ?? data.workflow_runs ?? [];
      collected.push(...items);
      if (items.length < perPage) break;
    }
    return collected;
  };
  return { rest, paginate };
}

function makeCore(outputs, logs) {
  return {
    info: (message) => logs.push(String(message)),
    warning: (message) => logs.push('warning: ' + String(message)),
    error: (message) => logs.push('error: ' + String(message)),
    notice: (message) => logs.push(String(message)),
    setFailed: (message) => logs.push('failed: ' + String(message)),
    setOutput: (name, value) => { outputs[name] = String(value); },
  };
}

(async () => {
  const results = [];
  for (const testCase of cases) {
    const outputs = {};
    const logs = [];
    const calls = [];
    let error = null;
    let clock = 0;
    // The push branch polls Validation with Date.now()/setTimeout. Drive the
    // clock instead of waiting 55 real minutes for the deadline path.
    Date.now = () => clock;
    globalThis.setTimeout = (fn, ms) => {
      clock += Number(ms) || 0;
      Promise.resolve().then(fn);
      return 0;
    };
    try {
      const api = makeApi(testCase.state, calls);
      const github = { rest: api.rest, paginate: api.paginate };
      const context = {
        eventName: testCase.eventName,
        repo: { owner: 'mrtrickdotorg', repo: 'kyth' },
        ...(testCase.context || {}),
      };
      const run = new Function(
        'context', 'github', 'core', 'return (async () => {\n' + script + '\n})();');
      await run(context, github, makeCore(outputs, logs));
    } catch (err) {
      error = err && err.stack ? String(err.stack) : String(err);
    } finally {
      Date.now = realNow;
      globalThis.setTimeout = realSetTimeout;
    }
    results.push({ name: testCase.name, outputs, logs, calls, error });
  }
  process.stdout.write(JSON.stringify(results));
})().catch((err) => { console.error(err); process.exit(1); });
"""


def validation_run(
    sha: str = MAIN_SHA,
    branch: str = "main",
    *,
    event: str = "push",
    status: str = "completed",
    conclusion: str | None = "success",
    run_id: int = 9000,
) -> dict:
    return {
        "id": run_id,
        "name": "Validation",
        "workflow_id": VALIDATION_ID,
        "head_sha": sha,
        "head_branch": branch,
        "event": event,
        "status": status,
        "conclusion": conclusion,
    }


def filler_runs(count: int = 250) -> list[dict]:
    """Other workflows' runs for main's tip, listed before Validation."""
    return [
        {
            "id": i,
            "name": "CVE Scan",
            "workflow_id": CVE_WORKFLOW["id"],
            "head_sha": MAIN_SHA,
            "head_branch": "main",
            "event": "schedule",
            "status": "completed",
            "conclusion": "success",
        }
        for i in range(1, count + 1)
    ]


def push_other_workflow_runs(count: int = 60) -> list[dict]:
    """Other workflows' push runs for the commit, listed before Validation."""
    return [
        {
            "id": 1000 + i,
            "name": "CodeQL",
            "workflow_id": CVE_WORKFLOW["id"],
            "head_sha": TESTING_SHA,
            "head_branch": "testing",
            "event": "push",
            "status": "completed",
            "conclusion": "success",
        }
        for i in range(1, count + 1)
    ]


def validation_filler_runs(count: int = 120) -> list[dict]:
    """Unfinished Validation runs for the pushed commit before its result."""
    return [
        {
            "id": 2000 + i,
            "name": "Validation",
            "workflow_id": VALIDATION_ID,
            "head_sha": TESTING_SHA,
            "head_branch": "testing",
            "event": "push",
            "status": "queued",
            "conclusion": None,
        }
        for i in range(1, count + 1)
    ]


def case(
    name: str,
    event_name: str,
    *,
    context: dict | None = None,
    workflows: list[dict] | None = None,
    runs: list[dict] | None = None,
) -> dict:
    return {
        "name": name,
        "eventName": event_name,
        "context": context or {},
        "state": {
            "workflows": [VALIDATION_WORKFLOW, CVE_WORKFLOW]
            if workflows is None
            else workflows,
            "tips": {"main": MAIN_SHA, "testing": TESTING_SHA},
            "runs": filler_runs() if runs is None else runs,
        },
    }


BOTH_VALIDATED = filler_runs() + [
    validation_run(TESTING_SHA, "testing", run_id=9001),
    validation_run(MAIN_SHA, "main", run_id=9002),
]


def workflow_run_case(name: str, run: dict) -> dict:
    return case(
        name,
        "workflow_run",
        context={
            "sha": MAIN_SHA,
            "ref": "refs/heads/main",
            "payload": {
                "workflow_run": {
                    "name": "Validation",
                    "event": "push",
                    "conclusion": "success",
                    "head_sha": TESTING_SHA,
                    "head_branch": "testing",
                    **run,
                }
            },
        },
    )


def dispatch_case(name: str, inputs: dict | None) -> dict:
    payload: dict = {}
    if inputs is not None:
        payload["inputs"] = inputs
    return case(
        name,
        "workflow_dispatch",
        context={"sha": MAIN_SHA, "ref": "refs/heads/main", "payload": payload},
    )


CASES = [
    # --- schedule: must prove BOTH branch tips have a passing push Validation
    case("schedule: both branch tips validated", "schedule", runs=BOTH_VALIDATED),
    case(
        "schedule: main tip has no Validation run",
        "schedule",
        runs=filler_runs() + [validation_run(TESTING_SHA, "testing")],
    ),
    case(
        "schedule: main Validation run is for another commit",
        "schedule",
        runs=filler_runs()
        + [
            validation_run(OTHER_SHA, "main", run_id=9001),
            validation_run(TESTING_SHA, "testing", run_id=9002),
        ],
    ),
    case(
        "schedule: main Validation run came from a manual dispatch",
        "schedule",
        runs=filler_runs()
        + [
            validation_run(MAIN_SHA, "main", event="workflow_dispatch"),
            validation_run(TESTING_SHA, "testing"),
        ],
    ),
    case(
        "schedule: main Validation run is not finished",
        "schedule",
        runs=filler_runs()
        + [
            validation_run(MAIN_SHA, "main", status="in_progress", conclusion=None),
            validation_run(TESTING_SHA, "testing"),
        ],
    ),
    case(
        "schedule: main Validation run failed",
        "schedule",
        runs=filler_runs()
        + [
            validation_run(MAIN_SHA, "main", conclusion="failure"),
            validation_run(TESTING_SHA, "testing"),
        ],
    ),
    case(
        "schedule: testing tip has no Validation run",
        "schedule",
        runs=filler_runs() + [validation_run(MAIN_SHA, "main")],
    ),
    case(
        "schedule: Validation workflow is not registered",
        "schedule",
        workflows=[CVE_WORKFLOW],
        runs=BOTH_VALIDATED,
    ),
    case(
        "schedule: Validation workflow is disabled",
        "schedule",
        workflows=[CVE_WORKFLOW, {**VALIDATION_WORKFLOW, "state": "disabled_inactivity"}],
        runs=BOTH_VALIDATED,
    ),
    # --- push: the pushed commit only builds after its Validation passes
    case(
        "push: Validation succeeded for the pushed commit",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        runs=filler_runs()
        + [validation_run(TESTING_SHA, "testing", event="push")],
    ),
    case(
        "push: Validation failed for the pushed commit",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        runs=filler_runs()
        + [
            validation_run(
                TESTING_SHA, "testing", event="push", conclusion="failure"
            )
        ],
    ),
    case(
        "push: Validation still running at the deadline",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        runs=filler_runs()
        + [
            validation_run(
                TESTING_SHA,
                "testing",
                event="push",
                status="in_progress",
                conclusion=None,
            )
        ],
    ),
    case(
        "push: no Validation run for the pushed commit",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        runs=filler_runs(),
    ),
    case(
        "push: Validation for the pushed commit came from a manual dispatch",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        runs=filler_runs()
        + [validation_run(TESTING_SHA, "testing", event="workflow_dispatch")],
    ),
    case(
        "push: Validation succeeded behind other workflow runs for the commit",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        runs=push_other_workflow_runs()
        + [validation_run(TESTING_SHA, "testing", event="push")],
    ),
    case(
        "push: Validation succeeded on a later page of Validation runs",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        runs=validation_filler_runs()
        + [validation_run(TESTING_SHA, "testing", event="push")],
    ),
    case(
        "push: Validation run is for another branch",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        runs=push_other_workflow_runs()
        + [validation_run(TESTING_SHA, "other", event="push")],
    ),
    case(
        "push: Validation workflow is not registered",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        workflows=[CVE_WORKFLOW],
        runs=push_other_workflow_runs()
        + [validation_run(TESTING_SHA, "testing", event="push")],
    ),
    case(
        "push: Validation workflow is disabled",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        workflows=[
            CVE_WORKFLOW,
            {**VALIDATION_WORKFLOW, "state": "disabled_inactivity"},
        ],
        runs=push_other_workflow_runs()
        + [validation_run(TESTING_SHA, "testing", event="push")],
    ),
    case(
        "push: Validation workflow is at an unexpected path",
        "push",
        context={"sha": TESTING_SHA, "ref": "refs/heads/testing"},
        workflows=[
            CVE_WORKFLOW,
            {**VALIDATION_WORKFLOW, "path": ".github/workflows/other.yml"},
        ],
        runs=push_other_workflow_runs()
        + [validation_run(TESTING_SHA, "testing", event="push")],
    ),
    # --- workflow_run: only a successful, non-scheduled Validation passes
    workflow_run_case("workflow_run: Validation succeeded", {}),
    workflow_run_case("workflow_run: Validation failed", {"conclusion": "failure"}),
    workflow_run_case("workflow_run: scheduled Validation is ignored", {"event": "schedule"}),
    workflow_run_case("workflow_run: another workflow succeeded", {"name": "CodeQL"}),
    # --- workflow_dispatch: default gates; only skip_validation opts out
    dispatch_case("workflow_dispatch: no inputs", None),
    dispatch_case("workflow_dispatch: skip_validation=false", {"skip_validation": "false"}),
    dispatch_case("workflow_dispatch: skip_validation=true", {"skip_validation": "true"}),
    dispatch_case(
        "workflow_dispatch: destination_testing boolean", {"destination_testing": True}
    ),
    dispatch_case(
        "workflow_dispatch: destination_testing string",
        {"destination_testing": "true"},
    ),
    dispatch_case(
        "workflow_dispatch: destination_testing wins over skip_validation",
        {"destination_testing": True, "skip_validation": "true"},
    ),
    # --- any other event must gate, never pass by default
    case("unknown event gates", "pull_request"),
]


def run_cases(script: str) -> dict[str, dict]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        harness = tmp_path / "harness.js"
        script_path = tmp_path / "gate.js"
        cases_path = tmp_path / "cases.json"
        harness.write_text(HARNESS, encoding="utf-8")
        script_path.write_text(script, encoding="utf-8")
        cases_path.write_text(json.dumps(CASES), encoding="utf-8")
        proc = subprocess.run(
            [NODE, str(harness), str(script_path), str(cases_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
    if proc.returncode != 0:
        raise AssertionError(
            f"gate harness exited {proc.returncode}\nstdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return {result["name"]: result for result in json.loads(proc.stdout)}


@unittest.skipUnless(NODE, "node runs the gate's GitHub Script in actions/github-script")
class BuildGateScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.script = gate_script()
        cls.results = run_cases(cls.script)

    def result(self, name: str) -> dict:
        return self.results[name]

    def assert_outputs(self, name: str, **expected: str | None) -> dict:
        result = self.result(name)
        self.assertIsNone(result["error"], result["error"])
        for key, value in expected.items():
            self.assertEqual(
                result["outputs"].get(key), value, f"{name}: output {key}"
            )
        return result

    # --- the gap that shipped: a missing identifier must fail here, not in CI
    def test_every_branch_runs_without_a_runtime_error(self):
        for name, result in self.results.items():
            with self.subTest(case=name):
                self.assertIsNone(result["error"], result["error"])

    def test_sliced_script_is_the_gate_script(self):
        self.assertIn("if (eventName === 'schedule')", self.script)
        self.assertIn("if (eventName === 'push')", self.script)
        self.assertNotIn("destination_testing_policy", self.script)

    # --- schedule
    def test_schedule_passes_only_when_both_tips_have_a_passing_validation(self):
        result = self.assert_outputs(
            "schedule: both branch tips validated",
            ok="true",
            validated="true",
            head_sha=MAIN_SHA,
            head_branch="main",
        )
        # The Validation run sits behind 250 other runs for main's tip. The
        # gate must ask the Validation workflow itself, not page the repo-wide
        # run list (that is what hid main@eb6e15cf's only passing run).
        queries = [call for call in result["calls"] if call[0] == "listWorkflowRuns"]
        self.assertTrue(queries, "the schedule gate did not query the Validation workflow")
        for query in queries:
            self.assertEqual(query[1], VALIDATION_ID, f"unfiltered run query: {query}")
        self.assertNotIn(
            "listWorkflowRunsForRepo",
            [call[0] for call in result["calls"]],
        )

    def test_schedule_gates_when_either_tip_lacks_a_passing_validation(self):
        for name in (
            "schedule: main tip has no Validation run",
            "schedule: main Validation run is for another commit",
            "schedule: main Validation run came from a manual dispatch",
            "schedule: main Validation run is not finished",
            "schedule: main Validation run failed",
            "schedule: testing tip has no Validation run",
        ):
            with self.subTest(case=name):
                self.assert_outputs(name, ok="false", validated="false")

    def test_schedule_gates_when_the_Validation_workflow_cannot_be_found(self):
        for name in (
            "schedule: Validation workflow is not registered",
            "schedule: Validation workflow is disabled",
        ):
            with self.subTest(case=name):
                self.assert_outputs(name, ok="false", validated="false")

    def test_schedule_gate_only_trusts_the_validation_workflow(self):
        schedule = self.script.split("if (eventName === 'schedule')", 1)[1].split(
            "if (eventName === 'workflow_dispatch')", 1
        )[0]
        self.assertIn("workflow_id: validationWorkflow.id", schedule)
        self.assertNotIn("listWorkflowRunsForRepo", schedule)

    # --- push
    def test_push_passes_only_after_a_successful_validation_for_that_commit(self):
        for name in (
            "push: Validation succeeded for the pushed commit",
            "push: Validation succeeded behind other workflow runs for the commit",
            "push: Validation succeeded on a later page of Validation runs",
        ):
            with self.subTest(case=name):
                self.assert_outputs(
                    name,
                    ok="true",
                    validated="true",
                    head_sha=TESTING_SHA,
                    head_branch="testing",
                )

    def test_push_queries_only_the_validation_workflow_and_pages_its_runs(self):
        for name in (
            "push: Validation succeeded for the pushed commit",
            "push: Validation succeeded behind other workflow runs for the commit",
            "push: Validation succeeded on a later page of Validation runs",
        ):
            with self.subTest(case=name):
                result = self.result(name)
                queries = [
                    call for call in result["calls"] if call[0] == "listWorkflowRuns"
                ]
                self.assertTrue(
                    queries, f"{name}: the push gate did not query the Validation workflow"
                )
                for query in queries:
                    self.assertEqual(
                        query[1], VALIDATION_ID, f"{name}: unfiltered run query: {query}"
                    )
                self.assertNotIn(
                    "listWorkflowRunsForRepo",
                    [call[0] for call in result["calls"]],
                )

    def test_push_gates_on_failed_missing_or_unrelated_validation(self):
        failed = self.assert_outputs(
            "push: Validation failed for the pushed commit",
            ok="false",
            validated="false",
            head_sha=TESTING_SHA,
            head_branch="testing",
        )
        self.assertTrue(any("gating build" in line for line in failed["logs"]))
        for name in (
            "push: Validation still running at the deadline",
            "push: no Validation run for the pushed commit",
            "push: Validation for the pushed commit came from a manual dispatch",
            "push: Validation run is for another branch",
        ):
            with self.subTest(case=name):
                result = self.assert_outputs(name, ok="false", head_sha=TESTING_SHA)
                self.assertTrue(
                    any("did not finish" in line for line in result["logs"]),
                    result["logs"],
                )

    def test_push_gates_when_the_validation_workflow_cannot_be_found(self):
        for name in (
            "push: Validation workflow is not registered",
            "push: Validation workflow is disabled",
            "push: Validation workflow is at an unexpected path",
        ):
            with self.subTest(case=name):
                result = self.assert_outputs(name, ok="false", head_sha=TESTING_SHA)
                self.assertTrue(
                    any("not found" in line for line in result["logs"]),
                    result["logs"],
                )

    # --- workflow_run
    def test_workflow_run_passes_the_validated_branch_and_sha(self):
        self.assert_outputs(
            "workflow_run: Validation succeeded",
            ok="true",
            validated="true",
            head_sha=TESTING_SHA,
            head_branch="testing",
        )

    def test_workflow_run_gates_on_failure_schedule_or_other_workflows(self):
        for name in (
            "workflow_run: Validation failed",
            "workflow_run: scheduled Validation is ignored",
            "workflow_run: another workflow succeeded",
        ):
            with self.subTest(case=name):
                self.assert_outputs(name, ok="false")

    # --- workflow_dispatch
    def test_dispatch_requires_the_explicit_skip_input(self):
        self.assert_outputs(
            "workflow_dispatch: no inputs",
            ok="false",
            head_sha=MAIN_SHA,
            head_branch="main",
        )
        self.assert_outputs(
            "workflow_dispatch: skip_validation=false", ok="false"
        )
        self.assert_outputs(
            "workflow_dispatch: skip_validation=true",
            ok="true",
            validated="false",
        )

    def test_dispatch_destination_preflight_never_unlocks_the_build(self):
        for name in (
            "workflow_dispatch: destination_testing boolean",
            "workflow_dispatch: destination_testing string",
            "workflow_dispatch: destination_testing wins over skip_validation",
        ):
            with self.subTest(case=name):
                self.assert_outputs(name, ok="false")

    def test_unknown_event_gates(self):
        self.assert_outputs("unknown event gates", ok="false")


if __name__ == "__main__":
    unittest.main()

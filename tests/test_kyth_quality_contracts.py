import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Retired Hub entry point: the bare console script and the Python package tree
# both name it. `kyth-welcome-launch` is the supported native launcher and is
# intentionally exempt, so the lookahead keeps it out of the match.
RETIRED_HUB_ENTRY_POINT = re.compile(r"kyth_welcome|kyth-welcome(?!-launch)")
# The Python Hub page modules (`page_gaming.py`) went with that tree, so a doc
# that names one reads as live code unless the module still exists here.
PAGE_MODULE = re.compile(r"\bpage_([a-z0-9_]+)\.py\b")


def names_retired_hub(line, live_pages):
    """True when a line names the retired Python/Qt Hub or one of its pages."""
    if RETIRED_HUB_ENTRY_POINT.search(line):
        return True
    return any(
        f"page_{name}" not in live_pages for name in PAGE_MODULE.findall(line)
    )

class QualityContractsTests(unittest.TestCase):
    def test_quality_dependencies_are_exactly_pinned(self):
        # requirements-validation.txt pins PyYAML for validate.sh's composite
        # action lint, so both gate requirement files need exact pins.
        for name in ("requirements-quality.txt", "requirements-validation.txt"):
            with self.subTest(requirements=name):
                requirements = (ROOT / name).read_text().splitlines()
                self.assertTrue(requirements)
                self.assertTrue(all(line.count("==") == 1 for line in requirements), requirements)
        justfile = (ROOT / "Justfile").read_text()
        self.assertIn("setup-quality:", justfile)
        self.assertIn(".venv-quality/bin/python", justfile)

    def test_zizmor_audits_composite_actions_too(self):
        # A composite action's run/env surface is the same as a workflow's;
        # auditing only .github/workflows left .github/actions unseen.
        validation = (ROOT / "build_files/scripts/validate.sh").read_text()
        command = validation.split("zizmor ", 1)[1].split("\n\n", 1)[0]
        self.assertIn(".github/workflows", command)
        self.assertIn(".github/actions", command)

    def test_ruff_covers_src_without_grandfathering_the_tree(self):
        # Ruff does not descend into build_files/kyth_shared or
        # build_files/kyth-installer (symlinks to src/), so linting only
        # build_files/ left the shipped runtime unchecked.
        quality = (ROOT / "build_files/scripts/run-quality.sh").read_text()
        commands = [
            line for line in quality.splitlines()
            if "-m ruff check --config" in line and "--select" not in line
        ]
        self.assertTrue(commands)
        self.assertIn("src", commands[0].split())

        import tomllib
        config = tomllib.loads((ROOT / "ruff.toml").read_text())
        ignores = config["lint"]["per-file-ignores"]
        blanket = [pattern for pattern in ignores if "src" in pattern and "*" in pattern]
        self.assertEqual(blanket, [], "grandfather files, not the whole src/ tree")
        self.assertTrue(
            any("src/" in pattern for pattern in ignores),
            "the known src/ BLE001 files must stay grandfathered explicitly",
        )

    def test_validation_publishes_coverage_even_on_failure(self):
        workflow = (ROOT / ".github/workflows/validation.yml").read_text()
        self.assertIn("./build_files/scripts/run-quality.sh", workflow)
        quality_job = re.split(
            r"^  [a-z][a-z0-9-]*:$",
            workflow.split("  quality:\n", 1)[1],
            maxsplit=1,
            flags=re.MULTILINE,
        )[0]
        self.assertNotIn("run: just ", quality_job)
        self.assertIn("run-quality.sh", quality_job)
        self.assertIn("if: always()", workflow)
        self.assertIn("coverage.xml", workflow)

    def test_validation_job_configures_rust_for_runtime_compile_tests(self):
        workflow = (ROOT / ".github/workflows/validation.yml").read_text()
        validation_job = workflow.split("  validation:\n", 1)[1].split("\n  quality:\n", 1)[0]
        self.assertIn("rustup toolchain install stable", validation_job)
        self.assertIn("rustup default stable", validation_job)
        self.assertIn("cargo --version", validation_job)

    def test_full_validation_jobs_have_timeout_headroom(self):
        workflow = (ROOT / ".github/workflows/validation.yml").read_text()
        for job_name, minimum_minutes in (
            ("validation", 30),
            ("hub-shell", 45),
            ("installer-shell", 45),
        ):
            job = re.search(
                rf"(?ms)^  {re.escape(job_name)}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)",
                workflow,
            )
            if job is None:
                self.fail(f"missing validation job {job_name}")
            timeout = re.search(
                r"^    timeout-minutes:\s*(\d+)\s*$", job.group(1), re.MULTILINE
            )
            if timeout is None:
                self.fail(f"{job_name} must declare its timeout")
            self.assertGreaterEqual(
                int(timeout.group(1)),
                minimum_minutes,
                f"{job_name} needs room for uncached dependencies and builds",
            )

    def test_validation_preserves_rustup_home_when_isolating_test_home(self):
        validation = (ROOT / "build_files/scripts/validate.sh").read_text()
        self.assertIn('rustup_home="${RUSTUP_HOME:-${HOME}/.rustup}"', validation)
        self.assertIn('cargo_home="${CARGO_HOME:-${HOME}/.cargo}"', validation)
        self.assertIn('export RUSTUP_HOME="${rustup_home}"', validation)
        self.assertIn('export CARGO_HOME="${cargo_home}"', validation)

    def test_pre_push_runs_the_same_quality_gate_as_ci(self):
        preflight = (ROOT / "build_files/scripts/ci-preflight.sh").read_text()
        self.assertIn("./build_files/scripts/run-quality.sh", preflight)

    def test_snapshot_preflight_uses_native_owner(self):
        preflight = (ROOT / "build_files/scripts/ci-preflight.sh").read_text()
        self.assertIn("kyth-snapshot-timeline", preflight)
        self.assertNotIn("from kyth_shared.snapshot_timeline", preflight)

        launcher = (ROOT / "build_files/kyth-snapshot-timeline").read_text()
        self.assertTrue(launcher.startswith("#!/usr/bin/env bash"))
        self.assertNotIn("kyth_shared.snapshot_timeline", launcher)

    def test_shared_package_build_callers_use_native_boundaries(self):
        hash_gate = (ROOT / "build_files/scripts/hash-gaming-versions.sh").read_text()
        self.assertIn("kyth-build-support", hash_gate)
        self.assertNotIn("kyth_shared.gaming_resolve", hash_gate)

        for path in (
            ROOT / "build_files/scripts/packages/12-vram-latency-and-copr-disable.sh",
            ROOT / "build_files/scripts/packages/19-vscode.sh",
            ROOT / "build_files/scripts/packages/21-windows-management-tools.sh",
            ROOT / "build_files/scripts/packages/23-tailscale.sh",
        ):
            source = path.read_text()
            self.assertIn("kyth-build-support", source, path.name)
            self.assertNotIn("kyth_shared.", source, path.name)

        optimization = (ROOT / "build_files/scripts/optimization-report.py").read_text()
        self.assertIn("kyth-probe", optimization)
        self.assertNotIn("from kyth_shared.system.probe", optimization)

        dockerfile = (ROOT / "Dockerfile").read_text()
        self.assertIn("--bin kyth-build-support", dockerfile)
        self.assertIn("/usr/bin/kyth-build-support", dockerfile)

        diagnostics = (ROOT / "build_files/scripts/branding/35-diagnostic-script-installs.sh").read_text()
        self.assertNotIn("install -m 0755 /ctx/kyth-qualify", diagnostics)
        self.assertIn("/usr/bin/kyth-qualify", dockerfile)

    def test_validation_tool_archives_do_not_require_archive_owners(self):
        installer = (ROOT / "build_files/scripts/install-validation-tools.sh").read_text()
        self.assertIn("--no-same-owner", installer)
        self.assertIn('SHELLCHECK_VERSION="${SHELLCHECK_VERSION:-', installer)
        self.assertIn('download_and_verify "shellcheck"', installer)

    def test_actionlint_release_supports_workflow_permission_scopes(self):
        installer = (ROOT / "build_files/scripts/install-validation-tools.sh").read_text()
        self.assertIn('ACTIONLINT_VERSION="${ACTIONLINT_VERSION:-1.7.12}"', installer)
        self.assertIn(
            'ACTIONLINT_SHA256="${ACTIONLINT_SHA256:-8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8}"',
            installer,
        )
        validation = (ROOT / ".github/workflows/validation.yml").read_text()
        self.assertIn("ACTIONLINT_VERSION: 1.7.12", validation)

    def test_validation_tool_cache_rejects_a_different_release(self):
        installer = (ROOT / "build_files/scripts/install-validation-tools.sh").read_text()
        self.assertIn('local source_record="${checksum_dir}/${name}.source"', installer)
        self.assertIn("source_url", installer)

    def test_critical_modules_have_explicit_thresholds(self):
        gate = (ROOT / "build_files/config/coverage-floors.json").read_text()
        for module in (
            "installer_service.py", "recovery.py",
            "windows_installer.py", "thirdparty.py", "user_polish.py", "vm_acceptance.py",
        ):
            self.assertIn(module, gate)

    def test_readme_is_not_rewritten_with_volatile_git_metadata(self):
        hook = (ROOT / ".githooks/pre-commit").read_text()
        readme = (ROOT / "README.md").read_text()
        self.assertNotIn("update-readme-snapshot", hook)
        self.assertNotIn("AUTO-README-START", readme)

    def test_optimization_budgets_are_part_of_validation(self):
        validation = (ROOT / "build_files/scripts/validate.sh").read_text()
        report = ROOT / "build_files/scripts/optimization-report.py"
        budgets = ROOT / "build_files/config/optimization-budgets.json"
        self.assertIn("optimization-report.py --check", validation)
        self.assertTrue(report.is_file())
        self.assertTrue(budgets.is_file())

    def test_retired_python_hub_ui_is_absent(self):
        self.assertFalse(
            any(path.is_file() for path in (ROOT / "src/kyth-welcome").rglob("*"))
        )
        self.assertFalse((ROOT / "fuzz/kyth_welcome_fuzzer.py").exists())
        self.assertFalse((ROOT / ".github/workflows/fuzzing.yml").exists())
        metadata = (ROOT / "pyproject.toml").read_text()
        self.assertNotIn('"src/kyth-welcome"', metadata)
        self.assertNotIn('"build_files/kyth-welcome"', metadata)
        # Nothing may re-wire the retired Hub: a hook or CI job that names the
        # deleted PySide6 smoke module fails the moment it runs, and a fuzz
        # build that packages kyth_welcome points at a deleted tree.
        for name in (".githooks/pre-push", ".clusterfuzzlite/build.sh"):
            text = (ROOT / name).read_text()
            with self.subTest(file=name):
                self.assertNotIn("kyth-welcome", text)
                self.assertNotIn("kyth_welcome", text)
                self.assertNotIn("test_kyth_welcome_hub_smoke", text)
                self.assertNotIn("gui-smoke", text)

    def test_living_docs_mark_retired_hub_paths_as_historical(self):
        # A doc that names src/kyth-welcome reads as current layout unless the
        # line says otherwise, and only a manual sweep has caught that so far.
        # .agents/plans/ is out of scope by design: those are dated records of
        # the Hub as it was, not descriptions of the current tree.
        markers = (
            "retired", "removed", "deleted", "historical", "former",
            "no longer", "gone", "deprecated",
        )
        live_pages = {
            path.stem
            for path in (ROOT / "src/kyth_shared/kyth_shared").glob("page_*.py")
        }
        self.assertIn("page_cluster", live_pages)
        plans = (ROOT / ".agents/plans").resolve()
        docs = [
            ROOT / "AGENTS.md",
            ROOT / "README.md",
            # In-tree docs that describe the Hub and its Rust migration sit
            # outside docs/, so they drift out of sight just as easily.
            ROOT / "src/kyth-hub-web/PARITY.md",
            ROOT / "src/kyth-shared-rs/MIGRATION.md",
        ] + sorted((ROOT / "docs").glob("*.md"))
        self.assertGreater(len(docs), 20)
        self.assertFalse([path for path in docs if plans in path.resolve().parents])
        offenders = []
        for path in docs:
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1
            ):
                if not names_retired_hub(line, live_pages):
                    continue
                if any(marker in line.lower() for marker in markers):
                    continue
                # A checked item records a completed removal, not a live path.
                if line.lstrip().startswith("- [x]"):
                    continue
                offenders.append(f"{path.name}:{number}: {line.strip()}")
        self.assertEqual([], offenders, "living docs name the retired Hub without a historical marker")

    def test_retired_hub_matcher_spares_the_launcher(self):
        # A bare kyth-welcome is the retired console script, so it has to match;
        # kyth-welcome-launch is installed today, so it must not.
        for retired in (
            "kyth-welcome",
            "/usr/bin/kyth-welcome",
            "`kyth-welcome --page updates`",
            "src/kyth-welcome/kyth_welcome/page_registry.py",
            "kyth_welcome.page_registry",
        ):
            with self.subTest(retired=retired):
                self.assertIsNotNone(RETIRED_HUB_ENTRY_POINT.search(retired))
        for current in (
            "kyth-welcome-launch",
            "/usr/bin/kyth-welcome-launch",
            "the `kyth-welcome-launch` compatibility boundary",
        ):
            with self.subTest(current=current):
                self.assertIsNone(RETIRED_HUB_ENTRY_POINT.search(current))
        # Page modules only count once they are gone from the live tree.
        self.assertTrue(
            names_retired_hub("Python `page_gaming.py` composes mixins", {"page_cluster"})
        )
        self.assertFalse(
            names_retired_hub("`page_cluster.py` groups tunable slices", {"page_cluster"})
        )

    def test_retired_python_hub_package_has_no_source_files(self):
        self.assertFalse(
            any(path.is_file() for path in (ROOT / "src/kyth-welcome").rglob("*"))
        )
        self.assertFalse((ROOT / "src/kyth-welcome/pyproject.toml").exists())

if __name__ == "__main__":
    unittest.main()

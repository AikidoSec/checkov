import os
import tempfile
import unittest
from pathlib import Path

from checkov.common.bridgecrew.severities import Severities, BcSeverities
from checkov.common.output.report import CheckType
from checkov.runner_filter import RunnerFilter
from checkov.helm.runner import Runner, find_chart_directories
from tests.helm.utils import helm_exists


class TestRunnerValid(unittest.TestCase):
    @unittest.skipIf(not helm_exists(), "helm not installed")
    def test_record_relative_path_with_relative_dir(self):
        # test whether the record's repo_file_path is correct, relative to the CWD (with a / at the start).

        # this is just constructing the scan dir as normal
        current_dir = os.path.dirname(os.path.realpath(__file__))
        scan_dir_path = os.path.join(current_dir, "runner", "resources", "infrastructure")

        # this is the relative path to the directory to scan (what would actually get passed to the -d arg)
        dir_rel_path = os.path.relpath(scan_dir_path).replace("\\", "/")

        checks_allowlist = ["CKV_K8S_42"]

        runner = Runner()
        report = runner.run(
            root_folder=dir_rel_path, runner_filter=RunnerFilter(framework=["helm"], checks=checks_allowlist)
        )

        all_checks = report.failed_checks + report.passed_checks
        self.assertEqual(len(report.passed_checks), 0)
        self.assertEqual(len(report.failed_checks), 1)
        self.assertEqual(report.check_type, CheckType.HELM)
        for record in all_checks:
            self.assertIn(record.repo_file_path, record.file_path)
        for resource in report.resources:
            self.assertIn('/helm-tiller/pwnchart/templates', resource)

    @unittest.skipIf(not helm_exists(), "helm not installed")
    def test_runner_honors_enforcement_rules(self):
        current_dir = os.path.dirname(os.path.realpath(__file__))
        scan_dir_path = os.path.join(current_dir, "runner", "resources", "infrastructure")

        runner = Runner()
        filter = RunnerFilter(framework=['helm'], use_enforcement_rules=True)
        # this is not quite a true test, because the checks don't have severities. However, this shows that the check registry
        # passes the report type properly to RunnerFilter.should_run_check, and we have tests for that method
        filter.enforcement_rule_configs = {CheckType.HELM: Severities[BcSeverities.OFF]}
        report = runner.run(
            root_folder=scan_dir_path, runner_filter=filter
        )

        self.assertEqual(len(report.failed_checks), 0)
        self.assertEqual(len(report.passed_checks), 0)
        self.assertEqual(len(report.skipped_checks), 0)
        self.assertEqual(len(report.parsing_errors), 0)
        
    @unittest.skipIf(not helm_exists(), "helm not installed")
    def test_runner_invalid_chart(self):
        current_dir = os.path.dirname(os.path.realpath(__file__))
        scan_dir_path = os.path.join(current_dir, "runner", "resources", "schema-registry")

        runner = Runner()
        filter = RunnerFilter(framework=['helm'], use_enforcement_rules=False)
        # this is not quite a true test, because the checks don't have severities. However, this shows that the check registry
        # passes the report type properly to RunnerFilter.should_run_check, and we have tests for that method
        report = runner.run(
            root_folder=scan_dir_path, runner_filter=filter
        )

        self.assertEqual(len(report.failed_checks), 0)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def _pod(name: str, annotations: str = "") -> str:
    return f"""apiVersion: v1
kind: Pod
metadata:
  name: {name}
{annotations}spec:
  containers:
    - name: c
      image: nginx
"""


def _make_wrapper_chart(root: Path) -> None:
    _write(root / "wrapper" / "Chart.yaml", "apiVersion: v2\nname: wrapper\nversion: 0.1.0\n")
    _write(root / "wrapper" / "templates" / "pod.yaml", _pod("workload"))
    _write(
        root / "wrapper" / "templates" / "tests" / "test-pod.yaml",
        _pod("test-pod", '  annotations:\n    "helm.sh/hook": test\n'),
    )
    _write(
        root / "wrapper" / "templates" / "hooks" / "pre-install.yaml",
        _pod("hook-pod", '  annotations:\n    "helm.sh/hook": pre-install\n'),
    )
    sub = root / "wrapper" / "charts" / "sub"
    _write(sub / "Chart.yaml", "apiVersion: v2\nname: sub\nversion: 0.1.0\n")
    _write(sub / "values.yaml", "podName: sub-default\n")
    _write(sub / "templates" / "pod.yaml", _pod("{{ .Values.podName }}"))
    _write(root / "wrapper" / "values.yaml", "sub:\n  podName: sub-overridden\n")


def _add_nested_subchart(root: Path) -> None:
    # wrapper/charts/sub/charts/inner, with a value set by both sub and wrapper
    inner = root / "wrapper" / "charts" / "sub" / "charts" / "inner"
    _write(inner / "Chart.yaml", "apiVersion: v2\nname: inner\nversion: 0.1.0\n")
    _write(inner / "values.yaml", "podName: inner-default\n")
    _write(inner / "templates" / "pod.yaml", _pod("{{ .Values.podName }}"))
    _write(root / "wrapper" / "charts" / "sub" / "values.yaml", "podName: sub-default\ninner:\n  podName: inner-from-sub\n")
    _write(root / "wrapper" / "values.yaml", "sub:\n  podName: sub-overridden\n  inner:\n    podName: inner-overridden\n")


def _rendered_resource_names(root: Path) -> set[str]:
    report = Runner().run(root_folder=str(root), runner_filter=RunnerFilter(framework=["helm"]))
    return {resource.rsplit(".", 1)[-1] for resource in report.resources}


class TestChartDiscoveryAndRendering(unittest.TestCase):
    def test_find_chart_directories_skips_vendored_subcharts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_wrapper_chart(root)
            _write(root / "standalone" / "Chart.yaml", "apiVersion: v2\nname: standalone\nversion: 0.1.0\n")

            chart_dirs = find_chart_directories(str(root), None, [])

            self.assertCountEqual(chart_dirs, [str(root / "wrapper"), str(root / "standalone")])

    def test_find_chart_directories_keeps_charts_folder_without_parent_chart(self):
        # a monorepo layout like repo/charts/<app> isn't a subchart folder, since repo/ has no Chart.yaml
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root / "charts" / "app1" / "Chart.yaml", "apiVersion: v2\nname: app1\nversion: 0.1.0\n")
            _write(root / "charts" / "app2" / "Chart.yaml", "apiVersion: v2\nname: app2\nversion: 0.1.0\n")

            chart_dirs = find_chart_directories(str(root), None, [])

            self.assertCountEqual(chart_dirs, [str(root / "charts" / "app1"), str(root / "charts" / "app2")])

    @unittest.skipIf(not helm_exists(), "helm not installed")
    def test_render_excludes_tests_and_standalone_subchart_but_keeps_hooks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_wrapper_chart(root)

            self.assertEqual(_rendered_resource_names(root), {"workload", "hook-pod", "sub-overridden"})

    @unittest.skipIf(not helm_exists(), "helm not installed")
    def test_subchart_not_rendered_standalone_when_parent_chart_yaml_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_wrapper_chart(root)
            _write(root / "wrapper" / "Chart.yaml", "name: [unclosed\n")

            self.assertEqual(_rendered_resource_names(root), set())

    @unittest.skipIf(not helm_exists(), "helm not installed")
    def test_subchart_not_rendered_standalone_when_parent_render_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_wrapper_chart(root)
            _write(root / "wrapper" / "templates" / "broken.yaml", '{{ fail "boom" }}\n')

            self.assertEqual(_rendered_resource_names(root), set())

    @unittest.skipIf(not helm_exists(), "helm not installed")
    def test_nested_subcharts_rendered_once_through_top_level_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_wrapper_chart(root)
            _add_nested_subchart(root)

            self.assertEqual(
                _rendered_resource_names(root), {"workload", "hook-pod", "sub-overridden", "inner-overridden"}
            )




if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import json
import shutil
from pathlib import Path
from subprocess import CompletedProcess, run

import pytest
from pytest_mock import MockerFixture

from checkov.common.bridgecrew.check_type import CheckType
from checkov.common.images.image_inventory import AIKIDO_IMAGES_OUTPUT_ENV, IMAGE_INVENTORY_FILE_NAME
from checkov.common.images.image_referencer import Image
from checkov.common.runners.runner_registry import RunnerRegistry
from checkov.common.util.banner import banner
from checkov.helm.runner import Runner as helm_runner
from checkov.kubernetes.runner import Runner as k8s_runner
from checkov.kustomize.runner import Runner as kustomize_runner
from checkov.runner_filter import RunnerFilter
from tests.helm.utils import helm_exists
from tests.kustomize.utils import kustomize_exists

K8S_RESOURCES = Path(__file__).parent.parent.parent / "kubernetes/image_referencer/resources/k8s"
HELM_CHART = Path(__file__).parent.parent.parent / "helm/runner/resources/image_referencer"


def _read_inventory(cwd: Path) -> list[dict]:
    return json.loads((cwd / IMAGE_INVENTORY_FILE_NAME).read_text())["images"]


def test_kubernetes_single_runner_writes_inventory_in_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # given: a repo with one plain k8s manifest, and the toggle on
    repo = tmp_path / "repo"
    (repo / "k8s").mkdir(parents=True)
    shutil.copy(K8S_RESOURCES / "cron_job.yaml", repo / "k8s" / "cron_job.yaml")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.setenv(AIKIDO_IMAGES_OUTPUT_ENV, "true")

    # when: single-runner path (no fork)
    registry = RunnerRegistry(banner, RunnerFilter(framework=[CheckType.KUBERNETES]), k8s_runner())
    registry.run(root_folder=str(repo))

    # then: results_images.json is next to where results.sarif would go
    entries = _read_inventory(cwd)
    assert entries == [
        {
            "name": "busybox:1.28",
            "file_path": "k8s/cron_job.yaml",
            "start_line": entries[0]["start_line"],
            "end_line": entries[0]["end_line"],
            "resource_id": "CronJob.default.hello",
            "framework": CheckType.KUBERNETES,
        }
    ]


@pytest.mark.skipif(not helm_exists(), reason="helm not installed")
def test_helm_and_kubernetes_parallel_runners_write_merged_inventory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # given: a helm chart with a templated image plus a plain manifest, two runners -> forked parallel path
    repo = tmp_path / "repo"
    # directory name must match the chart name in Chart.yaml, like a real repo would;
    # helm's "# Source:" lines use the chart name and checkov strips it only if the dir matches
    shutil.copytree(HELM_CHART, repo / "charts" / "hello-world")
    (repo / "k8s").mkdir()
    shutil.copy(K8S_RESOURCES / "cron_job.yaml", repo / "k8s" / "cron_job.yaml")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.setenv(AIKIDO_IMAGES_OUTPUT_ENV, "true")

    # when
    registry = RunnerRegistry(
        banner, RunnerFilter(framework=[CheckType.HELM, CheckType.KUBERNETES]), helm_runner(), k8s_runner()
    )
    registry.run(root_folder=str(repo))

    # then: the "{{ .Values.image.repository }}:{{ .Values.image.tag }}" reference comes back resolved
    entries = _read_inventory(cwd)
    by_framework = {(e["framework"], e["name"]): e for e in entries}

    helm_entry = by_framework[(CheckType.HELM, "nginx:1.16.0")]
    assert helm_entry["file_path"] == "charts/hello-world/templates/deployment.yaml"
    assert helm_entry["resource_id"].startswith("Pod.default.release-name-")

    k8s_entry = by_framework[(CheckType.KUBERNETES, "busybox:1.28")]
    assert k8s_entry["file_path"] == "k8s/cron_job.yaml"
    assert k8s_entry["resource_id"] == "CronJob.default.hello"


@pytest.mark.parametrize("requires_helm", [False, True])
def test_kustomize_only_retries_when_build_requests_helm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture, requires_helm: bool
) -> None:
    (tmp_path / "kustomization.yaml").write_text("resources:\n- https://example.com/remote-base\n")
    monkeypatch.setenv(AIKIDO_IMAGES_OUTPUT_ENV, "true")
    command = ["kustomize", "build"]
    with_helm = [*command, "--enable-helm"]
    results = [CompletedProcess(command, 0, b"rendered", b"")]
    if requires_helm:
        results = [
            CompletedProcess(command, 1, b"", b"must specify --enable-helm"),
            CompletedProcess(with_helm, 0, b"rendered", b""),
        ]
    render = mocker.patch("checkov.kustomize.runner.subprocess.run", side_effect=results)
    runner = kustomize_runner()
    runner.checkov_allow_kustomize_file_edits = False

    assert runner._get_kubectl_output(str(tmp_path), "kustomize", "overlay") == b"rendered"
    assert [call.args[0] for call in render.call_args_list] == ([command, with_helm] if requires_helm else [command])


@pytest.mark.skipif(not helm_exists() or not kustomize_exists(), reason="helm and kustomize required")
@pytest.mark.parametrize("scan_target", ["repo", "base", "relative_file"])
def test_kustomize_inventory_applies_tag_override_to_helm_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture, scan_target: str
) -> None:
    repo = tmp_path / "repo"
    base = repo / "base"
    shutil.copytree(HELM_CHART, base / "charts" / "hello-world")
    (base / "kustomization.yaml").write_text("helmCharts:\n- name: hello-world\n  releaseName: sample\n")
    overlay = repo / "overlays" / "prod"
    overlay.mkdir(parents=True)
    (overlay / "kustomization.yaml").write_text(
        "resources:\n- ../../base\nnamePrefix: prod-\nimages:\n- name: nginx\n  newTag: 1.27.5\n"
    )
    monkeypatch.chdir(repo if scan_target == "relative_file" else tmp_path)
    monkeypatch.setenv(AIKIDO_IMAGES_OUTPUT_ENV, "true")

    # Exercise real rendering and inventory without requiring a multiprocessing manager socket.
    mocker.patch("checkov.kustomize.runner.platform", system=lambda: "Windows")
    render = mocker.patch("checkov.kustomize.runner.subprocess.run", wraps=run)
    runner = kustomize_runner()
    runner.checkov_allow_kustomize_file_edits = False
    runner.templateRendererCommand = "kustomize"
    registry = RunnerRegistry(banner, RunnerFilter(framework=[CheckType.KUSTOMIZE]), runner)
    if scan_target == "relative_file":
        registry.run(root_folder=None, files=["base/kustomization.yaml"])
        expected = ("base/kustomization.yaml", "nginx:1.16.0")
    elif scan_target == "base":
        registry.run(root_folder=str(base))
        expected = ("kustomization.yaml", "nginx:1.16.0")
    else:
        registry.run(root_folder=str(repo))
        expected = ("overlays/prod/kustomization.yaml", "nginx:1.27.5")

    builds = [call.args[0] for call in render.call_args_list if call.args[0][:2] == ["kustomize", "build"]]
    assert builds == [["kustomize", "build", "--enable-helm"]]
    assert {(e["framework"], e["file_path"], e["name"]) for e in _read_inventory(Path.cwd())} == {
        (CheckType.KUSTOMIZE, *expected),
    }


@pytest.mark.skipif(not helm_exists() or not kustomize_exists(), reason="helm and kustomize required")
@pytest.mark.parametrize("render_succeeds", [True, False])
def test_helm_skips_charts_declared_by_kustomize_even_if_render_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture, render_succeeds: bool
) -> None:
    repo = tmp_path / "repo"
    base = repo / "base"
    shutil.copytree(HELM_CHART, base / "vendor" / "hello-world")
    shutil.copytree(HELM_CHART, repo / "standalone" / "hello-world")
    (base / "kustomization.yaml").write_text(
        "helmGlobals:\n  chartHome: vendor\nhelmCharts:\n- name: hello-world\n  releaseName: sample\n"
    )
    overlay = repo / "overlays" / "prod"
    overlay.mkdir(parents=True)
    extra_resource = "extra.yaml" if render_succeeds else "missing.yaml"
    (overlay / "kustomization.yaml").write_text(
        f"resources:\n- ../../base\n- {extra_resource}\n"
        "images:\n- name: nginx\n  newTag: 1.27.5\n"
    )
    shutil.copy(K8S_RESOURCES / "cron_job.yaml", overlay / "extra.yaml")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(AIKIDO_IMAGES_OUTPUT_ENV, "true")
    mocker.patch("checkov.kustomize.runner.platform", system=lambda: "Windows")
    runner = kustomize_runner()
    runner.templateRendererCommand = "kustomize"
    registry = RunnerRegistry(banner, RunnerFilter(framework=[CheckType.HELM, CheckType.KUSTOMIZE]), helm_runner(), runner)
    registry.run(root_folder=str(repo))

    entries = _read_inventory(tmp_path)
    helm_paths = {e["file_path"] for e in entries if e["framework"] == CheckType.HELM}
    assert helm_paths == {"standalone/hello-world/templates/deployment.yaml"}
    assert any(e["name"] == "nginx:1.27.5" for e in entries) is render_succeeds


def test_nothing_written_when_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    shutil.copy(K8S_RESOURCES / "cron_job.yaml", repo / "cron_job.yaml")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.delenv(AIKIDO_IMAGES_OUTPUT_ENV, raising=False)

    registry = RunnerRegistry(banner, RunnerFilter(framework=[CheckType.KUBERNETES]), k8s_runner())
    registry.run(root_folder=str(repo))

    assert not (cwd / IMAGE_INVENTORY_FILE_NAME).exists()
    assert registry.image_inventory == []


def test_multiple_root_folders_accumulate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # main.py calls registry.run() once per "-d"; every call must rewrite the file with everything so far,
    # each entry relative to the root folder it was scanned under
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    monkeypatch.setenv(AIKIDO_IMAGES_OUTPUT_ENV, "true")
    registry = RunnerRegistry(banner, RunnerFilter(framework=[CheckType.KUBERNETES]), k8s_runner())

    def image(root: str, rel: str, name: str) -> Image:
        path = f"{root}/{rel}"
        return Image(file_path=path, name=name, start_line=1, end_line=2, related_resource_id=f"{path}:Pod.default.p")

    registry._write_image_inventory({CheckType.KUBERNETES: [image("/repo/a", "cron_job.yaml", "busybox:1.28")]}, "/repo/a")
    assert {e["file_path"] for e in _read_inventory(cwd)} == {"cron_job.yaml"}

    registry._write_image_inventory({CheckType.KUBERNETES: [image("/repo/b", "pod.yaml", "nginx")]}, "/repo/b")
    assert {(e["file_path"], e["name"]) for e in _read_inventory(cwd)} == {
        ("cron_job.yaml", "busybox:1.28"),
        ("pod.yaml", "nginx"),
    }

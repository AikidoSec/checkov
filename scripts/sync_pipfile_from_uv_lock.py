#!/usr/bin/env python3
"""
Write Pipfile from uv.lock with every dependency (including transitive) pinned.
This makes `pipenv lock` fast because there is nothing to resolve.
Run from repo root. Requires: uv.
"""
import re
import subprocess
import sys
from pathlib import Path


def requirement_name(spec: str) -> str:
    """Name part of 'pkg==1.0' or 'pkg @ git+https://...'."""
    return re.split(r"==| @ ", spec, maxsplit=1)[0]


def get_pinned_requirements() -> list[tuple[str, str]]:
    """Run uv export (default + dev) and return list of (package_spec, marker_or_empty)."""
    repo = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        [
            "uv", "export", "--all-extras",
            "--format", "requirements-txt",
            "--no-header", "--no-annotate", "--no-emit-project", "--no-hashes",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        sys.exit(result.returncode)
    out: list[tuple[str, str]] = []
    for line in result.stdout.splitlines():
        line = line.strip().rstrip("\\").strip()
        if not line or line.startswith("#") or line.startswith("--"):
            continue
        # spec is "package==version" or "package @ git+url@ref", optionally followed by "; marker"
        spec, _, marker = (s.strip() for s in line.partition(";"))
        if "==" not in spec and " @ " not in spec:
            continue
        name = requirement_name(spec).split("[")[0].lower()
        if name == "checkov":
            continue
        out.append((spec, marker))
    return out


def pipfile_line(spec: str, marker: str) -> str:
    """One Pipfile line: name = value (pinned or git ref, with optional marker)."""
    name = requirement_name(spec)
    if " @ " in spec:
        url = spec.split(" @ ", 1)[1].strip()
        if not url.startswith("git+"):
            print(f"Unsupported direct reference for {name}: {url}", file=sys.stderr)
            sys.exit(1)
        repo_url, sep, ref = url.removeprefix("git+").rpartition("@")
        if not sep or "/" in ref:
            repo_url, ref = url.removeprefix("git+"), ""
        value = f'git = "{repo_url}"' + (f', ref = "{ref}"' if ref else "")
    else:
        value = f'version = "=={spec.split("==", 1)[1].split()[0]}"'
    if marker:
        value += f', markers = "{marker}"'
    return f"{name} = {{{value}}}"


def main() -> None:
    repo = Path(__file__).resolve().parent.parent
    python_version = "3.14"  # match pyproject / uv.lock
    reqs = get_pinned_requirements()
    by_name = {requirement_name(spec).lower(): (spec, m) for spec, m in reqs}
    lines = [
        "[[source]]",
        'name = "pypi"',
        'url = "https://pypi.org/simple"',
        "verify_ssl = true",
        "",
        "# Full transitive deps from uv.lock (pinned so pipenv lock is fast)",
        "[packages]",
        *[pipfile_line(spec, m) for _, (spec, m) in sorted(by_name.items())],
        "",
        "[requires]",
        f'python_version = "{python_version}"',
        "",
    ]
    (repo / "Pipfile").write_text("\n".join(lines))
    print(f"Wrote Pipfile with {len(by_name)} pinned packages (from uv.lock)", file=sys.stderr)


if __name__ == "__main__":
    main()

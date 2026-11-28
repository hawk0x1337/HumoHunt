"""
Supply-chain pins for container images and CI actions (threat T10).

    python scripts/images.py check     # fail if any image/action is not pinned (CI gate)
    python scripts/images.py updates   # show pinned images whose tag now points to a new digest

Rules enforced by ``check``:
- docker-compose.yml: every ``image:`` is ``name@sha256:<64 hex>``, except a service that is built
  locally (has ``build:``) — its image is produced here and cannot be pinned by digest;
- Dockerfile: every external ``FROM``/``COPY --from=`` is pinned by digest (stage names excepted)
  and there is no unpinned ``# syntax=`` frontend directive;
- every pin carries its human tag in a ``# tag: …`` comment (needed by ``updates``);
- .github/workflows/*.yml: every ``uses:`` is pinned to a full 40-hex commit SHA.

``updates`` asks the registries' HTTP API (anonymous pull token) which digest each tag points to
now. It never pulls images and never edits files: updating a pin is a manual change, verified by
``make ci``.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
SHA40 = re.compile(r"@[0-9a-f]{40}$")
TAG_COMMENT = re.compile(r"#\s*tag:\s*(\S+)")


@dataclass(frozen=True)
class Pin:
    file: str
    line: int
    image: str  # name@sha256:...
    tag: str | None  # from the "# tag:" comment


def _compose_pins(problems: list[str]) -> list[Pin]:
    path = ROOT / "docker-compose.yml"
    lines = path.read_text(encoding="utf-8").splitlines()
    services = yaml.safe_load("\n".join(lines))["services"]
    pins: list[Pin] = []
    for name, svc in services.items():
        image = svc.get("image")
        if image is None or "build" in svc:
            continue  # locally built image: cannot be pinned by digest
        line_no, tag = next(
            ((i + 1, m.group(1) if (m := TAG_COMMENT.search(ln)) else None)
             for i, ln in enumerate(lines) if f"image: {image}" in ln),
            (0, None),
        )  # fmt: skip
        if not DIGEST.search(image):
            problems.append(
                f"docker-compose.yml: service {name!r} image {image!r} not pinned by digest"
            )
        elif tag is None:
            problems.append(
                f"docker-compose.yml:{line_no}: pin for {name!r} lacks a '# tag:' comment"
            )
        pins.append(Pin("docker-compose.yml", line_no, image, tag))
    return pins


def _dockerfile_pins(problems: list[str]) -> list[Pin]:
    lines = (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines()
    stages: set[str] = set()
    pins: list[Pin] = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if re.match(r"#\s*syntax\s*=", stripped) and not DIGEST.search(stripped):
            problems.append(f"Dockerfile:{i + 1}: unpinned '# syntax=' frontend directive")
        ref = None
        if m := re.match(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", stripped, re.I):
            ref = m.group(1)
            if m.group(2):
                stages.add(m.group(2).lower())
        elif m := re.search(r"COPY\s+.*--from=(\S+)", stripped, re.I):
            ref = m.group(1)
        if ref is None or ref.lower() in stages:
            continue
        previous = lines[i - 1] if i else ""
        tag_match = TAG_COMMENT.search(previous)
        if not DIGEST.search(ref):
            problems.append(f"Dockerfile:{i + 1}: {ref!r} not pinned by digest")
        elif tag_match is None:
            problems.append(
                f"Dockerfile:{i + 1}: pin {ref!r} lacks a '# tag:' comment on the line above"
            )
        pins.append(Pin("Dockerfile", i + 1, ref, tag_match.group(1) if tag_match else None))
    return pins


def _workflow_problems() -> list[str]:
    problems = []
    for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        for i, line in enumerate(wf.read_text(encoding="utf-8").splitlines()):
            m = re.search(r"uses:\s*(\S+)", line)
            if m and not m.group(1).startswith("./") and not SHA40.search(m.group(1)):
                problems.append(
                    f"{wf.relative_to(ROOT)}:{i + 1}: action {m.group(1)!r} "
                    "not pinned to a commit SHA"
                )
    return problems


def collect() -> tuple[list[Pin], list[str]]:
    problems: list[str] = []
    pins = _compose_pins(problems) + _dockerfile_pins(problems)
    return pins, problems + _workflow_problems()


def _registry(repo_ref: str) -> tuple[str, str, str]:
    """'postgres' -> (token_url, manifest_base, repo); handles Docker Hub and ghcr.io."""
    if repo_ref.startswith("ghcr.io/"):
        repo = repo_ref.removeprefix("ghcr.io/")
        return (f"https://ghcr.io/token?scope=repository:{repo}:pull", "https://ghcr.io/v2", repo)
    repo = repo_ref if "/" in repo_ref else f"library/{repo_ref}"
    return (
        f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull",
        "https://registry-1.docker.io/v2",
        repo,
    )


_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])  # fmt: skip


def _https(url: str, **kwargs: object) -> urllib.request.Request:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-https URL: {url}")
    return urllib.request.Request(url, **kwargs)  # type: ignore[arg-type]  # urllib kwargs  # noqa: S310 - https enforced above


def current_digest(image_name: str, tag: str) -> str:
    token_url, base, repo = _registry(image_name)
    with urllib.request.urlopen(_https(token_url), timeout=30) as resp:  # noqa: S310 - https only
        token = json.loads(resp.read())["token"]
    request = _https(
        f"{base}/{repo}/manifests/{tag}", method="HEAD",
        headers={"Authorization": f"Bearer {token}", "Accept": _ACCEPT},
    )  # fmt: skip
    with urllib.request.urlopen(request, timeout=30) as resp:  # noqa: S310 - https only
        digest: str = resp.headers["Docker-Content-Digest"]
    return digest


def main(argv: list[str]) -> int:
    mode = argv[1] if len(argv) > 1 else "check"
    pins, problems = collect()
    if mode == "check":
        for p in problems:
            print(f"UNPINNED  {p}")
        print(f"{len(pins)} image pins checked, {len(problems)} problem(s)")
        return 1 if problems else 0
    if mode == "updates":
        stale = 0
        for pin in pins:
            name, _, pinned = pin.image.partition("@")
            if pin.tag is None:
                print(f"?        {pin.file}:{pin.line} {name}: no '# tag:' comment")
                continue
            tag = pin.tag.rpartition(":")[2] if ":" in pin.tag else pin.tag
            now = current_digest(name, tag)
            state = "current" if now == pinned else "UPDATE"
            stale += state == "UPDATE"
            where = f"{pin.file}:{pin.line}"
            print(f"{state:8} {where} {name}:{tag}  pinned {pinned[7:19]}  now {now[7:19]}")
        print(f"{stale} pin(s) have a newer digest; update manually and run `make ci`")
        return 0
    print("usage: images.py check|updates", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

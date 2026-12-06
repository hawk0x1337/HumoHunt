"""
Static checks of deployment configuration — regression tests for the Phase 0 review findings
(L1 pins, L2 code ownership, L5 Postgres readiness, L6 CI secrets, L7 Neo4j user) and the
compose hardening decisions. No Docker needed: files are parsed, not run.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_secret_generator_exclusive_create(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = _load_script("gen_env")
    shutil.copy(ROOT / ".env.example", tmp_path / ".env.example")
    target = tmp_path / ".env"
    target.write_text("other writer", encoding="utf-8")
    # Simulate a competing creator after the optimistic existence check.
    monkeypatch.setattr(Path, "exists", lambda _: False)
    assert script.main([], root=tmp_path) == 1
    assert target.read_text(encoding="utf-8") == "other writer"


def _load_script(name: str) -> ModuleType:
    module_name = f"_humohunt_script_{name}"
    spec = importlib.util.spec_from_file_location(module_name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolve string annotations through sys.modules, so register before executing
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _compose() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    return data


def _services() -> dict[str, dict[str, Any]]:
    services: dict[str, dict[str, Any]] = _compose()["services"]
    return services


# L1 / T10 ---------------------------------------------------------------------------------------


def test_all_images_and_actions_are_pinned() -> None:
    pins, problems = _load_script("images").collect()
    assert problems == []
    assert len(pins) >= 6  # 4 compose services + Dockerfile bases + uv


# Dev compose hardening ---------------------------------------------------------------------------


def test_dev_compose_publishes_ports_on_loopback_only() -> None:
    """docker-compose.yml is the DEVELOPMENT/CI stack: every published port binds 127.0.0.1.
    (A production deployment is a separate artifact with its own exposure rules.)"""
    for name, svc in _services().items():
        for port in svc.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), f"{name}: {port}"


def test_dev_compose_requires_every_secret() -> None:
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for var in ("HUMOHUNT_CLICKHOUSE__PASSWORD", "HUMOHUNT_NEO4J__PASSWORD",
                "HUMOHUNT_POSTGRES__PASSWORD"):  # fmt: skip
        assert re.search(r"\$\{" + var + r":\?", text), f"{var} must use ${{VAR:?}} (no default)"


def test_healthchecks_put_no_secret_on_the_command_line() -> None:
    for name, svc in _services().items():
        test = " ".join(svc.get("healthcheck", {}).get("test", []))
        assert "--password" not in test, name
        assert not re.search(r"\s-p\s", test), name
        assert "CLICKHOUSE_PASSWORD" not in test, name


def test_postgres_readiness_uses_tcp_not_socket() -> None:  # L5
    test = " ".join(_services()["postgres"]["healthcheck"]["test"])
    assert "pg_isready -h 127.0.0.1" in test


def test_neo4j_community_admin_user_is_fixed() -> None:  # L7
    assert _services()["neo4j"]["environment"]["NEO4J_AUTH"].startswith("neo4j/")
    assert _services()["api"]["environment"]["HUMOHUNT_NEO4J__USER"] == "neo4j"


def test_api_container_is_hardened() -> None:
    api = _services()["api"]
    assert api["read_only"] is True
    assert api["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in api["security_opt"]


# L2 / M1 -----------------------------------------------------------------------------------------


def test_runtime_image_code_is_root_owned_and_runs_unprivileged() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    runtime = dockerfile.split(" AS runtime", 1)[1]
    assert "--chown" not in runtime
    assert re.search(r"^USER hunt$", runtime, re.M)
    assert "HUMOHUNT_ENV=production" in runtime


# Local CI == workflow ----------------------------------------------------------------------------


def test_local_ci_runs_the_same_steps_as_the_workflow() -> None:
    """scripts/ci.sh must run the workflow's `run:` commands, in the same order."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    wf_steps: list[str] = []
    for job in ("test", "supply-chain", "integration"):
        for s in workflow["jobs"][job]["steps"]:
            run = s.get("run", "").strip()
            if run.startswith(("make ", "uv sync", "uv lock")):
                wf_steps.append(run)
    # Each GitHub job starts on a fresh runner and re-runs `uv sync`; locally one sync suffices.
    first_sync = wf_steps.index("uv sync --frozen")
    expected = [s for i, s in enumerate(wf_steps) if s != "uv sync --frozen" or i == first_sync]

    ci_sh = (ROOT / "scripts/ci.sh").read_text(encoding="utf-8")
    local_steps = [m.group(1).strip() for m in re.finditer(r"^step \S+\s+(.+)$", ci_sh, re.M)]
    # The local `integration` step is a shell function; its gate is `make test-integration`.
    assert re.search(r"^integration\(\) \{.*?make test-integration", ci_sh, re.M | re.S)
    local_steps = ["make test-integration" if s == "integration" else s for s in local_steps]
    assert local_steps == expected


# L6 ----------------------------------------------------------------------------------------------


def test_gen_env_creates_independent_secrets_and_never_overwrites(tmp_path: Path) -> None:
    gen_env = _load_script("gen_env")
    shutil.copy(ROOT / ".env.example", tmp_path / ".env.example")

    assert gen_env.main([], root=tmp_path) == 0
    env = (tmp_path / ".env").read_text(encoding="utf-8")
    values = [ln.split("=", 1)[1] for ln in env.splitlines()
              if not ln.startswith("#") and re.search(r"(PASSWORD|SECRET_KEY)=", ln)]  # fmt: skip
    assert len(values) == 4
    assert len(set(values)) == 4  # independent per variable
    assert all(len(v) >= 32 for v in values)
    assert not any("CHANGE_ME" in ln for ln in env.splitlines() if not ln.startswith("#"))

    before = (tmp_path / ".env").read_bytes()
    assert gen_env.main([], root=tmp_path) == 1  # refuses to overwrite
    assert (tmp_path / ".env").read_bytes() == before


def test_gen_env_github_mask_masks_every_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gen_env = _load_script("gen_env")
    shutil.copy(ROOT / ".env.example", tmp_path / ".env.example")
    assert gen_env.main(["--github-mask"], root=tmp_path) == 0
    masked = {ln.removeprefix("::add-mask::") for ln in capsys.readouterr().out.splitlines()
              if ln.startswith("::add-mask::")}  # fmt: skip
    env = (tmp_path / ".env").read_text(encoding="utf-8")
    secret_re = re.compile(r"(PASSWORD|SECRET_KEY)=")
    secret_lines = [ln for ln in env.splitlines() if secret_re.search(ln) and ln[:1] != "#"]
    secrets_in_env = {ln.split("=", 1)[1] for ln in secret_lines}
    assert secrets_in_env <= masked

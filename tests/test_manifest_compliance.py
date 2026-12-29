from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from keentool.cli import _format_diag_report, _output, main


REPO_ROOT = Path(__file__).resolve().parent.parent

# Allowed synthetic MAC prefixes/patterns from AGENTS.md
ALLOWED_SYNTHETIC_MACS = {
    "aa:bb:cc:11:22:33",
    "00:11:22:33:44:55",
    "11:22:33:44:55:66",
    "de:ad:be:ef:00:01",
    "de:ad:be:ef:00:02",
    "aa:bb:cc:dd:ee:ff",
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
}

MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
KEENDNS_RE = re.compile(r"\b[a-zA-Z0-9-]+\.keenetic\.(?:pro|link|name|io|net)\b")
ALLOWED_KEENDNS = {
    "your-router.keenetic.pro",
    "test.keenetic.pro",
    "example.keenetic.pro",
    "demo.keenetic.pro",
    "my-router.keenetic.pro",
}


def _iter_repo_text_files() -> list[Path]:
    files: list[Path] = []
    for sub in ("src", "tests", "skills", "README.md", "AGENTS.md", "CONTEXT.md"):
        target = REPO_ROOT / sub
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for path in target.rglob("*"):
                if path.is_file() and path.suffix in {".py", ".md", ".toml", ".json", ".txt"}:
                    if "__pycache__" not in path.parts:
                        files.append(path)
    return files


def test_no_real_mac_or_keendns_leaks_in_repo() -> None:
    """Guardrail from AGENTS.md: ensure no real MAC addresses or personal KeenDNS domains leak into repo."""
    violations: list[str] = []
    for path in _iter_repo_text_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        rel = path.relative_to(REPO_ROOT)

        for mac in MAC_RE.findall(text):
            low = mac.lower()
            if low not in ALLOWED_SYNTHETIC_MACS and not low.startswith(("aa:bb:cc:", "00:11:22:", "de:ad:be:")):
                violations.append(f"{rel}: suspicious MAC {mac}")

        for domain in KEENDNS_RE.findall(text):
            low = domain.lower()
            if low not in ALLOWED_KEENDNS:
                violations.append(f"{rel}: suspicious KeenDNS domain {domain}")

    assert not violations, "Potential real network data leaked into repo:\n" + "\n".join(violations)


def test_output_unmask_controls_secret_redaction(capsys: pytest.CaptureFixture[str]) -> None:
    payload = {"user": "admin", "password": "super-secret-value"}

    _output(payload, raw_json=True, unmask=False)
    redacted = json.loads(capsys.readouterr().out)
    assert redacted["password"] == "[REDACTED]"

    _output(payload, raw_json=True, unmask=True)
    unmasked = json.loads(capsys.readouterr().out)
    assert unmasked["password"] == "super-secret-value"


def test_format_diag_report_honest_uptime_na(capsys: pytest.CaptureFixture[str]) -> None:
    diag = {
        "status": "ok",
        "system": {"model": "KN-1811", "release": "5.1.3", "uptime": None},
        "checks": {},
        "issues": [],
    }
    _format_diag_report(diag, is_tty=False)
    out = capsys.readouterr().out
    assert "Uptime: N/A" in out
    assert "0h 0m" not in out


def test_post_rejects_redacted_placeholder(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.argv", ["keentool", "post", "user", '{"password": "[REDACTED]"}'])
    mock_client = MagicMock()
    with patch("keentool.cli.KeeneticClient", return_value=mock_client):
        with pytest.raises(SystemExit) as exc:
            main()
    assert exc.value.code == 2
    mock_client.post.assert_not_called()
    assert "REDACTED" in capsys.readouterr().err


def test_skill_md_within_manifest_line_budget() -> None:
    skill_path = REPO_ROOT / "skills" / "keentool" / "SKILL.md"
    lines = skill_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 75, f"SKILL.md has {len(lines)} lines; keep it concise per Agentic Tool Manifest"

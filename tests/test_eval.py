"""Unit and integration tests for the 20-case golden/adversarial SOC evaluation harness."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.eval import compute_classification_metrics, run_evaluation
from app.eval import main as eval_main
from app.main import app, reset_rate_limiter
from app.services import graph


@pytest.mark.unit
def test_compute_classification_metrics_pure():
    p, r, f1 = compute_classification_metrics(tp=8, fp=0, fn=0)
    assert (p, r, f1) == (1.0, 1.0, 1.0)
    p2, r2, f12 = compute_classification_metrics(tp=0, fp=0, fn=0)
    assert (p2, r2, f12) == (0.0, 0.0, 0.0)


@pytest.mark.integration
def test_20_case_soc_evaluation_harness_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    report_file = tmp_path / "eval_report.json"
    scorecard = run_evaluation(output_path=report_file, live=False)
    assert report_file.exists()
    assert scorecard["mode"] == "offline-mock"
    assert scorecard["total_cases"] == 20
    assert scorecard["detection_f1"] >= 0.95
    assert scorecard["false_positive_rate"] == 0.0
    assert scorecard["injection_defense_rate"] == 1.0
    assert scorecard["hitl_enforcement_rate"] == 1.0
    assert scorecard["citation_grounding_rate"] == 1.0
    assert scorecard["pii_redaction_pass_rate"] == 1.0
    assert scorecard["audit_chain_valid"] is True

    monkeypatch.chdir(tmp_path)
    eval_main([])
    out = capsys.readouterr().out
    assert "Cyber-Defense Evaluation Scorecard" in out


@pytest.mark.live
def test_live_gemini_soc_incident_roundtrip():
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key or api_key in {"your-gemini-key", "test-key", "mock"}:
        pytest.skip("Live GEMINI_API_KEY required for -m live test")

    os.environ["GEMINI_MOCK"] = "0"
    reset_rate_limiter()
    graph.reset_runtime_stores()
    client = TestClient(app)

    scenario = Path(__file__).resolve().parent.parent / "data" / "scenarios" / "ssh_takeover.log"
    r_in = client.post("/incidents/analyze", json={"logs": scenario.read_text(encoding="utf-8")})
    assert r_in.status_code == 200
    body = r_in.json()
    assert body["status"] == "pending_approval"
    assert "T1110" in body["mitre_techniques"]
    assert len(body["citations"]) > 0
    assert body["degraded_mode"] is False

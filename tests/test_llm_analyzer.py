"""Tests unitaires — llm_analyzer.py"""
import json
import pytest
from unittest.mock import patch
from analyzer.llm_analyzer import LLMAnalyzer
from parser.arch_parser import Architecture, Component


def make_architecture():
    return Architecture(
        name="TestArch",
        network_topology="flat",
        raw_description="description test",
        components=[
            Component(name="Redis", type="cache", version="6.0",
                      exposure="internal", misconfigurations=["sans auth"]),
            Component(name="Nginx", type="web", version="1.18",
                      exposure="internet"),
        ],
    )


FAKE_REPORT = {
    "vulnerabilities": [
        {"id": "VULN-001", "component": "Redis", "type": "RCE",
         "severity": "CRITICAL", "cvss_score": 10.0, "confidence": 0.95,
         "cve_hint": "CVE-2022-0543", "cwe_id": "CWE-306",
         "description": "Redis sans auth", "attack_vector": "redis-cli",
         "mitre_technique": "T1190", "affected_data": "all"},
        {"id": "VULN-002", "component": "Nginx", "type": "DoS",
         "severity": "LOW", "cvss_score": 3.0, "confidence": 0.5,
         "cve_hint": None, "cwe_id": "CWE-400",
         "description": "Faible", "attack_vector": "réseau",
         "mitre_technique": "T1499", "affected_data": "none"},
    ],
    "attack_chains": [],
    "risk_score": 87,
    "risk_justification": "Très exposé",
    "summary": "Architecture risquée.",
}


@patch("analyzer.llm_analyzer.ollama.chat")
def test_analyze_returns_dict(mock_chat):
    """analyze() retourne un dictionnaire."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_REPORT)}}
    analyzer = LLMAnalyzer()
    result = analyzer.analyze(make_architecture())
    assert isinstance(result, dict)
    assert "vulnerabilities" in result


@patch("analyzer.llm_analyzer.ollama.chat")
def test_confidence_filter_removes_low_confidence(mock_chat):
    """Les vulnérabilités avec confidence < 0.7 sont filtrées."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_REPORT)}}
    analyzer = LLMAnalyzer()
    result = analyzer.analyze(make_architecture())

    # VULN-002 a confidence=0.5 → doit être filtrée
    ids = [v["id"] for v in result["vulnerabilities"]]
    assert "VULN-001" in ids
    assert "VULN-002" not in ids


@patch("analyzer.llm_analyzer.ollama.chat")
def test_risk_score_preserved(mock_chat):
    """Le score de risque est conservé tel quel."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_REPORT)}}
    analyzer = LLMAnalyzer()
    result = analyzer.analyze(make_architecture())
    assert result["risk_score"] == 87


def test_format_components():
    """_format_components produit une chaîne lisible."""
    analyzer = LLMAnalyzer()
    arch = make_architecture()
    formatted = analyzer._format_components(arch)
    assert "Redis" in formatted
    assert "v6.0" in formatted
    assert "sans auth" in formatted
    assert "Nginx" in formatted


@patch("analyzer.llm_analyzer.ollama.chat")
def test_analyze_handles_json_with_extra_text(mock_chat):
    """analyze() extrait le JSON même si le LLM ajoute du texte."""
    raw = "Analyse complète :\n" + json.dumps(FAKE_REPORT) + "\nFin."
    mock_chat.return_value = {"message": {"content": raw}}
    analyzer = LLMAnalyzer()
    result = analyzer.analyze(make_architecture())
    assert "vulnerabilities" in result

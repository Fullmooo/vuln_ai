"""Tests unitaires — report_builder.py"""
import json
import pytest
from pathlib import Path
from output.report_builder import ReportBuilder


SAMPLE_REPORT = {
    "vulnerabilities": [
        {"id": "VULN-001", "component": "Redis", "type": "RCE",
         "severity": "CRITICAL", "cvss_score": 10.0,
         "cve_hint": "CVE-2022-0543", "cwe_id": "CWE-306",
         "description": "Redis sans authentification",
         "attack_vector": "redis-cli -h target ping",
         "mitre_technique": "T1190"},
        {"id": "VULN-002", "component": "Nginx", "type": "DoS",
         "severity": "MEDIUM", "cvss_score": 5.0,
         "cve_hint": None, "cwe_id": "CWE-400",
         "description": "Configuration faible",
         "attack_vector": "flood", "mitre_technique": None},
    ],
    "attack_scenarios": [],
    "mitigations": [],
    "attack_chains": [],
    "risk_score": 87,
    "risk_justification": "Architecture très exposée",
    "summary": "Plusieurs vulnérabilités critiques détectées.",
}


@pytest.fixture
def builder(tmp_path):
    return ReportBuilder(output_dir=str(tmp_path))


def test_build_json_creates_file(builder, tmp_path):
    """build_json crée bien un fichier JSON."""
    path = builder.build_json(SAMPLE_REPORT, "test.json")
    assert path.exists()
    assert path.suffix == ".json"


def test_build_json_content(builder, tmp_path):
    """Le fichier JSON contient les bonnes données."""
    path = builder.build_json(SAMPLE_REPORT, "test.json")
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    assert data["risk_score"] == 87
    assert len(data["vulnerabilities"]) == 2


def test_build_html_creates_file(builder, tmp_path):
    """build_html crée bien un fichier HTML."""
    path = builder.build_html(SAMPLE_REPORT, "TestArch", "flat", "test.html")
    assert path.exists()
    assert path.suffix == ".html"


def test_build_html_contains_vulnerabilities(builder):
    """Le rapport HTML contient les vulnérabilités."""
    path = builder.build_html(SAMPLE_REPORT, "TestArch", "flat", "test.html")
    content = path.read_text(encoding="utf-8")
    assert "Redis" in content
    assert "CVE-2022-0543" in content
    assert "CRITICAL" in content


def test_build_html_contains_risk_score(builder):
    """Le rapport HTML affiche le score de risque."""
    path = builder.build_html(SAMPLE_REPORT, "TestArch", "flat", "test.html")
    content = path.read_text(encoding="utf-8")
    assert "87" in content


def test_build_html_sorted_by_cvss(builder):
    """Les vulnérabilités sont triées par CVSS décroissant dans le HTML."""
    path = builder.build_html(SAMPLE_REPORT, "TestArch", "flat", "test.html")
    content = path.read_text(encoding="utf-8")
    pos_redis = content.find("Redis")
    pos_nginx = content.find("Nginx")
    assert pos_redis < pos_nginx


def test_build_json_output_dir_created(tmp_path):
    """ReportBuilder crée le dossier de sortie s'il n'existe pas."""
    new_dir = tmp_path / "new_reports"
    builder = ReportBuilder(output_dir=str(new_dir))
    assert new_dir.exists()

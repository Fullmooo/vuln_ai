"""Tests unitaires — mitigation_gen.py"""
import json
import pytest
from unittest.mock import patch
from mitigations.mitigation_gen import MitigationGenerator, Mitigation


FAKE_MITIGATIONS = {
    "mitigations": [
        {
            "vulnerability_id": "VULN-001",
            "title": "Activer requirepass Redis",
            "type": "Config",
            "priority": "IMMEDIATE",
            "effort": "LOW",
            "description": "Ajouter requirepass dans redis.conf",
            "implementation_steps": [
                "1. Editer /etc/redis/redis.conf",
                "2. Ajouter requirepass MonMotDePasse",
                "3. systemctl restart redis",
            ],
            "verification": "redis-cli ping => NOAUTH",
            "references": ["CVE-2022-0543"],
        },
        {
            "vulnerability_id": "VULN-002",
            "title": "Migrer vers TLS 1.3",
            "type": "Config",
            "priority": "SHORT_TERM",
            "effort": "MEDIUM",
            "description": "Désactiver TLS 1.0 et 1.1 dans nginx.conf",
            "implementation_steps": ["1. Editer nginx.conf"],
            "verification": "openssl s_client -connect host:443",
            "references": [],
        },
    ]
}


@patch("mitigations.mitigation_gen.ollama.chat")
def test_generate_returns_list(mock_chat):
    """generate() retourne une liste de Mitigation."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_MITIGATIONS)}}
    gen = MitigationGenerator()
    vulns = [{"id": "VULN-001", "component": "Redis", "severity": "CRITICAL",
              "type": "RCE", "cve_hint": "CVE-2022-0543", "cvss_score": 10.0}]
    result = gen.generate(vulns)
    assert isinstance(result, list)
    assert len(result) == 2


@patch("mitigations.mitigation_gen.ollama.chat")
def test_generate_mitigation_fields(mock_chat):
    """Chaque mitigation a les bons champs."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_MITIGATIONS)}}
    gen = MitigationGenerator()
    result = gen.generate([])
    m = result[0]
    assert m.vulnerability_id == "VULN-001"
    assert m.priority == "IMMEDIATE"
    assert m.effort == "LOW"
    assert len(m.implementation_steps) == 3


@patch("mitigations.mitigation_gen.ollama.chat")
def test_generate_handles_partial_json(mock_chat):
    """generate() récupère les mitigations même si le JSON est tronqué."""
    partial = '{"mitigations": [{"vulnerability_id": "VULN-001", "title": "Fix",' \
              '"type": "Config", "priority": "IMMEDIATE", "effort": "LOW",' \
              '"description": "desc", "implementation_steps": [],' \
              '"verification": "test", "references": []}]'  # JSON non fermé
    mock_chat.return_value = {"message": {"content": partial}}
    gen = MitigationGenerator()
    result = gen.generate([])
    assert isinstance(result, list)


def test_extract_partial_mitigations_valid():
    """_extract_partial_mitigations extrait les objets JSON valides."""
    gen = MitigationGenerator()
    raw = '[{"vulnerability_id": "V1", "title": "T1"}, {"vulnerability_id": "V2"'
    results = gen._extract_partial_mitigations(raw)
    assert len(results) == 1
    assert results[0]["vulnerability_id"] == "V1"


def test_extract_partial_mitigations_skips_invalid_fragments():
    """_extract_partial_mitigations ignore les fragments JSON invalides."""
    gen = MitigationGenerator()
    # Fragment invalide intercalé entre deux valides
    raw = '{"vulnerability_id": "V1", "title": "T1"}{invalid json here}{"vulnerability_id": "V2", "title": "T2"}'
    results = gen._extract_partial_mitigations(raw)
    ids = [r["vulnerability_id"] for r in results]
    assert "V1" in ids
    assert "V2" in ids


# ── Lignes 99-101 : JSON avec texte autour ───────────────────────────────

@patch("mitigations.mitigation_gen.ollama.chat")
def test_generate_extracts_json_from_surrounding_text(mock_chat):
    """generate() extrait le JSON même entouré de texte."""
    raw = "Voici les mitigations :\n" + json.dumps(FAKE_MITIGATIONS) + "\nFin."
    mock_chat.return_value = {"message": {"content": raw}}
    gen = MitigationGenerator()
    result = gen.generate([])
    assert len(result) == 2


@patch("mitigations.mitigation_gen.ollama.chat")
def test_generate_skips_invalid_mitigations(mock_chat):
    """Les mitigations avec des champs manquants sont ignorées."""
    bad_data = {"mitigations": [
        {"title": "OK", "type": "Config", "priority": "IMMEDIATE",
         "effort": "LOW", "description": "d", "verification": "v",
         "vulnerability_id": "VULN-001", "implementation_steps": [],
         "references": []},
        {"title": "Incomplet"},  # manque vulnerability_id et autres champs requis
    ]}
    mock_chat.return_value = {"message": {"content": json.dumps(bad_data)}}
    gen = MitigationGenerator()
    result = gen.generate([])
    assert len(result) == 1

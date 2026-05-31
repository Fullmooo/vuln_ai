"""Tests unitaires — attack_gen.py"""
import json
import pytest
from unittest.mock import patch
from scenarios.attack_gen import AttackScenarioGenerator, AttackScenario, AttackStep
from parser.arch_parser import Architecture, Component


FAKE_SCENARIOS = {
    "scenarios": [
        {
            "title": "Compromission via Redis",
            "objective": "Accès root + exfiltration",
            "threat_actor": "Attaquant externe opportuniste",
            "prerequisites": ["Port 6379 accessible"],
            "impact": "Confidentialité, Intégrité, Disponibilité compromises",
            "detection_difficulty": "LOW",
            "cves_used": ["CVE-2022-0543"],
            "kill_chain_steps": [
                {
                    "phase": "Initial Access",
                    "technique_id": "T1190",
                    "description": "Connexion Redis sans auth",
                    "tools": ["redis-cli"],
                    "iocs": ["connexion port 6379"],
                },
                {
                    "phase": "Execution",
                    "technique_id": "T1059",
                    "description": "CONFIG SET cron injection",
                    "tools": ["redis-cli"],
                    "iocs": ["BGSAVE dans les logs"],
                },
            ],
        }
    ]
}


def make_architecture():
    return Architecture(
        name="TestArch", network_topology="flat",
        raw_description="test", components=[
            Component(name="Redis", type="cache", version="6.0", exposure="internal"),
        ],
    )


@patch("scenarios.attack_gen.ollama.chat")
def test_generate_returns_scenarios(mock_chat):
    """generate() retourne une liste d'AttackScenario."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_SCENARIOS)}}
    gen = AttackScenarioGenerator()
    result = gen.generate([], make_architecture())
    assert isinstance(result, list)
    assert len(result) == 1
    assert isinstance(result[0], AttackScenario)


@patch("scenarios.attack_gen.ollama.chat")
def test_generate_scenario_fields(mock_chat):
    """Les scénarios ont les bons champs."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_SCENARIOS)}}
    gen = AttackScenarioGenerator()
    result = gen.generate([], make_architecture())
    s = result[0]
    assert s.title == "Compromission via Redis"
    assert s.detection_difficulty == "LOW"
    assert "CVE-2022-0543" in s.cves_used


@patch("scenarios.attack_gen.ollama.chat")
def test_generate_kill_chain_steps(mock_chat):
    """Les étapes de la kill chain sont correctement parsées."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_SCENARIOS)}}
    gen = AttackScenarioGenerator()
    result = gen.generate([], make_architecture())
    steps = result[0].kill_chain_steps
    assert len(steps) == 2
    assert steps[0].technique_id == "T1190"
    assert "redis-cli" in steps[0].tools


@patch("scenarios.attack_gen.ollama.chat")
def test_generate_handles_truncated_json(mock_chat):
    """generate() gère un JSON tronqué sans crasher."""
    truncated = '{"scenarios": [{"title": "Test", "objective": "obj"'
    mock_chat.return_value = {"message": {"content": truncated}}
    gen = AttackScenarioGenerator()
    result = gen.generate([], make_architecture())
    assert isinstance(result, list)


@patch("scenarios.attack_gen.ollama.chat")
def test_generate_skips_invalid_scenario(mock_chat):
    """Les scénarios avec des champs manquants sont ignorés."""
    bad = {"scenarios": [
        {"title": "OK", "objective": "obj", "threat_actor": "hacker",
         "impact": "total", "detection_difficulty": "HIGH",
         "cves_used": [], "kill_chain_steps": []},
        {"incomplete": True},
    ]}
    mock_chat.return_value = {"message": {"content": json.dumps(bad)}}
    gen = AttackScenarioGenerator()
    result = gen.generate([], make_architecture())
    assert len(result) == 1


def test_attack_step_model():
    """AttackStep accepte des champs optionnels vides."""
    step = AttackStep(phase="Initial Access", technique_id="T1190", description="test")
    assert step.tools == []
    assert step.iocs == []


# ── Lignes 116-118 : JSON avec texte autour ───────────────────────────────

@patch("scenarios.attack_gen.ollama.chat")
def test_generate_extracts_json_from_surrounding_text(mock_chat):
    """generate() extrait le JSON même entouré de texte."""
    raw = "Voici les scénarios :\n" + json.dumps(FAKE_SCENARIOS) + "\nFin."
    mock_chat.return_value = {"message": {"content": raw}}
    gen = AttackScenarioGenerator()
    result = gen.generate([], make_architecture())
    assert len(result) == 1


# ── Ligne 126 : JSON tronqué avec }, récupérable ─────────────────────────

@patch("scenarios.attack_gen.ollama.chat")
def test_generate_recovers_truncated_json_with_closing(mock_chat):
    """generate() récupère un JSON tronqué qui a un }, à exploiter."""
    partial = '{"scenarios": [{"title": "Test", "objective": "obj", "threat_actor": "hacker", ' \
              '"impact": "total", "detection_difficulty": "HIGH", "cves_used": [], ' \
              '"kill_chain_steps": []}, {"incomplete":'
    mock_chat.return_value = {"message": {"content": partial}}
    gen = AttackScenarioGenerator()
    result = gen.generate([], make_architecture())
    assert isinstance(result, list)

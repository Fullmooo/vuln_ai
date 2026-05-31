"""Tests unitaires — arch_parser.py"""
import json
import pytest
from unittest.mock import patch, MagicMock
from parser.arch_parser import ArchitectureParser, Architecture, Component


FAKE_LLM_RESPONSE = {
    "name": "MediConnect Corp",
    "network_topology": "flat network",
    "components": [
        {
            "name": "Nginx",
            "type": "web",
            "version": "1.18",
            "exposure": "internet",
            "technologies": ["TLS 1.2"],
            "misconfigurations": ["TLS 1.2 uniquement"],
        },
        {
            "name": "Redis",
            "type": "cache",
            "version": "6.0",
            "exposure": "internal",
            "technologies": [],
            "misconfigurations": ["sans authentification"],
        },
    ],
}


@patch("parser.arch_parser.ollama.chat")
def test_parse_returns_architecture(mock_chat):
    """Le parser retourne un objet Architecture valide."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_LLM_RESPONSE)}}

    parser = ArchitectureParser(model="llama3.1")
    arch = parser.parse("description de test")

    assert isinstance(arch, Architecture)
    assert arch.name == "MediConnect Corp"
    assert arch.network_topology == "flat network"
    assert len(arch.components) == 2


@patch("parser.arch_parser.ollama.chat")
def test_parse_components_fields(mock_chat):
    """Les composants ont les bons champs."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_LLM_RESPONSE)}}

    parser = ArchitectureParser()
    arch = parser.parse("description")

    nginx = arch.components[0]
    assert nginx.name == "Nginx"
    assert nginx.version == "1.18"
    assert nginx.exposure == "internet"
    assert "TLS 1.2 uniquement" in nginx.misconfigurations


@patch("parser.arch_parser.ollama.chat")
def test_parse_preserves_raw_description(mock_chat):
    """La description brute est conservée dans l'objet Architecture."""
    mock_chat.return_value = {"message": {"content": json.dumps(FAKE_LLM_RESPONSE)}}

    parser = ArchitectureParser()
    description = "architecture MediConnect avec Redis sans auth"
    arch = parser.parse(description)

    assert arch.raw_description == description


@patch("parser.arch_parser.ollama.chat")
def test_parse_handles_json_with_surrounding_text(mock_chat):
    """Le parser extrait le JSON même si le LLM ajoute du texte autour."""
    raw = "Voici le JSON : " + json.dumps(FAKE_LLM_RESPONSE) + " Fin."
    mock_chat.return_value = {"message": {"content": raw}}

    parser = ArchitectureParser()
    arch = parser.parse("test")
    assert arch.name == "MediConnect Corp"


def test_component_optional_version():
    """Un composant peut avoir une version à None."""
    c = Component(name="SSH", type="infra", exposure="internet")
    assert c.version is None
    assert c.misconfigurations == []

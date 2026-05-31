"""Tests unitaires — threat_intel.py"""
import pytest
from unittest.mock import patch, MagicMock
from intelligence.threat_intel import ThreatIntelEnricher


# ── Lignes 17-28 : get_epss() ──────────────────────────────────────────────

@patch("intelligence.threat_intel.requests.get")
def test_get_epss_single_cve(mock_get):
    """get_epss() retourne score et percentile pour un CVE."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = {
        "data": [{"cve": "CVE-2022-0543", "epss": "0.97", "percentile": "0.99"}]
    }
    mock_get.return_value.raise_for_status = MagicMock()
    enricher = ThreatIntelEnricher()
    result = enricher.get_epss("CVE-2022-0543")
    assert result["epss_score"] == pytest.approx(0.97)
    assert result["epss_percentile"] == pytest.approx(0.99)


@patch("intelligence.threat_intel.requests.get")
def test_get_epss_empty_data(mock_get):
    """get_epss() retourne None si aucune donnée."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = {"data": []}
    mock_get.return_value.raise_for_status = MagicMock()
    enricher = ThreatIntelEnricher()
    result = enricher.get_epss("CVE-9999-9999")
    assert result["epss_score"] is None


@patch("intelligence.threat_intel.requests.get")
def test_get_epss_handles_error(mock_get):
    """get_epss() retourne None en cas d'erreur réseau."""
    mock_get.side_effect = Exception("timeout")
    enricher = ThreatIntelEnricher()
    result = enricher.get_epss("CVE-2022-0543")
    assert result["epss_score"] is None
    assert result["epss_percentile"] is None


# ── Ligne 33 : get_epss_batch() liste vide ────────────────────────────────

def test_get_epss_batch_empty_list():
    """get_epss_batch() retourne {} si aucun CVE fourni."""
    enricher = ThreatIntelEnricher()
    result = enricher.get_epss_batch([])
    assert result == {}


# ── Lignes 45-46 : get_epss_batch() erreur ───────────────────────────────

@patch("intelligence.threat_intel.requests.get")
def test_get_epss_batch_handles_error(mock_get):
    """get_epss_batch() retourne {} en cas d'erreur."""
    mock_get.side_effect = Exception("timeout")
    enricher = ThreatIntelEnricher()
    result = enricher.get_epss_batch(["CVE-2022-0543"])
    assert result == {}


# ── Lignes 59-60 : _load_kev() erreur ────────────────────────────────────

@patch("intelligence.threat_intel.requests.get")
def test_load_kev_handles_error(mock_get):
    """_load_kev() retourne un set vide en cas d'erreur."""
    mock_get.side_effect = Exception("network error")
    enricher = ThreatIntelEnricher()
    result = enricher._load_kev()
    assert isinstance(result, set)
    assert len(result) == 0


# ── Ligne 68 : get_kev_count() ────────────────────────────────────────────

@patch("intelligence.threat_intel.requests.get")
def test_get_kev_count(mock_get):
    """get_kev_count() retourne le nombre de CVEs dans le catalogue."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = {
        "vulnerabilities": [{"cveID": "CVE-A"}, {"cveID": "CVE-B"}]
    }
    mock_get.return_value.raise_for_status = MagicMock()
    enricher = ThreatIntelEnricher()
    assert enricher.get_kev_count() == 2


# ── Lignes 91-93 : enrich() sans CVE hint ────────────────────────────────

@patch("intelligence.threat_intel.requests.get")
def test_enrich_vuln_without_cve(mock_get):
    """enrich() gère les vulnérabilités sans CVE hint."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = {"data": []}
    mock_get.return_value.raise_for_status = MagicMock()
    enricher = ThreatIntelEnricher()
    enricher._kev_cache = set()
    vulns = [{"cve_hint": None, "cvss_score": 5.0}]
    result = enricher.enrich(vulns)
    assert result[0]["epss_score"] is None
    assert result[0]["in_cisa_kev"] is False


FAKE_EPSS = {
    "data": [
        {"cve": "CVE-2022-0543", "epss": "0.9752", "percentile": "0.9997"},
        {"cve": "CVE-2023-43208", "epss": "0.8100", "percentile": "0.9800"},
    ]
}

FAKE_KEV = {
    "vulnerabilities": [
        {"cveID": "CVE-2022-0543"},
        {"cveID": "CVE-2021-44228"},
    ]
}


@patch("intelligence.threat_intel.requests.get")
def test_get_epss_batch(mock_get):
    """get_epss_batch retourne les scores EPSS pour plusieurs CVEs."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_EPSS
    mock_get.return_value.raise_for_status = MagicMock()

    enricher = ThreatIntelEnricher()
    results = enricher.get_epss_batch(["CVE-2022-0543", "CVE-2023-43208"])

    assert "CVE-2022-0543" in results
    assert results["CVE-2022-0543"]["epss_score"] == pytest.approx(0.9752)
    assert results["CVE-2022-0543"]["epss_percentile"] == pytest.approx(0.9997)


@patch("intelligence.threat_intel.requests.get")
def test_is_in_kev_true(mock_get):
    """is_in_kev retourne True pour un CVE dans le catalogue CISA."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_KEV
    mock_get.return_value.raise_for_status = MagicMock()

    enricher = ThreatIntelEnricher()
    assert enricher.is_in_kev("CVE-2022-0543") is True


@patch("intelligence.threat_intel.requests.get")
def test_is_in_kev_false(mock_get):
    """is_in_kev retourne False pour un CVE absent du catalogue."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_KEV
    mock_get.return_value.raise_for_status = MagicMock()

    enricher = ThreatIntelEnricher()
    assert enricher.is_in_kev("CVE-2099-9999") is False


@patch("intelligence.threat_intel.requests.get")
def test_kev_cache(mock_get):
    """Le catalogue CISA KEV est chargé une seule fois (cache)."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_KEV
    mock_get.return_value.raise_for_status = MagicMock()

    enricher = ThreatIntelEnricher()
    enricher.is_in_kev("CVE-2022-0543")
    enricher.is_in_kev("CVE-2021-44228")

    assert mock_get.call_count == 1


def test_compute_priority_kev_boost():
    """Un CVE dans KEV avec CVSS élevé obtient une priorité maximale."""
    enricher = ThreatIntelEnricher()
    vuln = {"cvss_score": 10.0, "epss_score": 0.97, "in_cisa_kev": True}
    priority = enricher._compute_priority(vuln)
    assert priority > 0.9


def test_compute_priority_no_kev():
    """Un CVE hors KEV avec CVSS moyen a une priorité intermédiaire."""
    enricher = ThreatIntelEnricher()
    vuln = {"cvss_score": 7.0, "epss_score": 0.1, "in_cisa_kev": False}
    priority = enricher._compute_priority(vuln)
    assert 0.3 < priority < 0.7


def test_compute_priority_null_values():
    """_compute_priority gère les valeurs None sans erreur."""
    enricher = ThreatIntelEnricher()
    vuln = {"cvss_score": None, "epss_score": None, "in_cisa_kev": False}
    priority = enricher._compute_priority(vuln)
    assert priority == 0.0


@patch("intelligence.threat_intel.requests.get")
def test_enrich_adds_fields(mock_get):
    """enrich() ajoute epss_score, in_cisa_kev et threat_priority à chaque vuln."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_EPSS
    mock_get.return_value.raise_for_status = MagicMock()

    enricher = ThreatIntelEnricher()
    enricher._kev_cache = {"CVE-2022-0543"}

    vulns = [{"cve_hint": "CVE-2022-0543", "cvss_score": 10.0}]
    result = enricher.enrich(vulns)

    assert "epss_score" in result[0]
    assert "in_cisa_kev" in result[0]
    assert "threat_priority" in result[0]
    assert result[0]["in_cisa_kev"] is True

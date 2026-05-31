"""Tests unitaires — cve_mapper.py"""
import pytest
from unittest.mock import patch, MagicMock
from mapper.cve_mapper import CVEMapper


FAKE_NVD_RESPONSE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2022-0543",
                "vulnStatus": "Analyzed",
                "descriptions": [{"lang": "en", "value": "Redis RCE vulnerability"}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}
                    ]
                },
                "weaknesses": [{"description": [{"value": "CWE-306"}]}],
            }
        }
    ]
}

FAKE_NVD_LOW_SCORE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-9999",
                "vulnStatus": "Analyzed",
                "descriptions": [{"lang": "en", "value": "Low severity"}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 3.0, "vectorString": "CVSS:3.1/AV:L"}}
                    ]
                },
                "weaknesses": [],
            }
        }
    ]
}


@patch("mapper.cve_mapper.requests.get")
def test_search_by_keyword_returns_results(mock_get):
    """search_by_keyword retourne les CVEs avec CVSS >= 7.0."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_NVD_RESPONSE
    mock_get.return_value.raise_for_status = MagicMock()

    mapper = CVEMapper(rate_limit_delay=0)
    results = mapper.search_by_keyword("redis unauthenticated", limit=5)

    assert len(results) == 1
    assert results[0]["cve_id"] == "CVE-2022-0543"
    assert results[0]["cvss_score"] == 10.0


@patch("mapper.cve_mapper.requests.get")
def test_search_filters_low_cvss(mock_get):
    """Les CVEs avec CVSS < 7.0 sont filtrées."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_NVD_LOW_SCORE
    mock_get.return_value.raise_for_status = MagicMock()

    mapper = CVEMapper(rate_limit_delay=0)
    results = mapper.search_by_keyword("low vuln", limit=5)
    assert len(results) == 0


@patch("mapper.cve_mapper.requests.get")
def test_get_cve_details_extracts_cwe(mock_get):
    """get_cve_details extrait le CWE correctement."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_NVD_RESPONSE
    mock_get.return_value.raise_for_status = MagicMock()

    mapper = CVEMapper(rate_limit_delay=0)
    details = mapper.get_cve_details("CVE-2022-0543")

    assert details["cve_id"] == "CVE-2022-0543"
    assert details["cvss_score"] == 10.0
    assert "CWE-306" in details["cwe_ids"]


@patch("mapper.cve_mapper.requests.get")
def test_search_handles_api_error(mock_get):
    """En cas d'erreur API, search_by_keyword retourne une liste vide."""
    mock_get.side_effect = Exception("timeout")
    mapper = CVEMapper(rate_limit_delay=0)
    results = mapper.search_by_keyword("test", limit=5)
    assert results == []


def test_fallback_classification_redis():
    """Le fallback CWE pour Redis sans auth est CWE-306."""
    mapper = CVEMapper()
    result = mapper._fallback_classification("Redis", "no authentication")
    assert result["cwe"] == "CWE-306"


def test_fallback_classification_jwt():
    """Le fallback pour JWT retourne CWE-347."""
    mapper = CVEMapper()
    result = mapper._fallback_classification("JWT HS256", "algorithm confusion")
    assert result["cwe"] == "CWE-347"


def test_extract_cvss_v31():
    """_extract_cvss lit correctement le score CVSSv3.1."""
    mapper = CVEMapper()
    metrics = {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}
    assert mapper._extract_cvss(metrics) == 9.8


def test_extract_cvss_fallback_v2():
    """_extract_cvss retombe sur CVSSv2 si v3 absent."""
    mapper = CVEMapper()
    metrics = {"cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]}
    assert mapper._extract_cvss(metrics) == 7.5


def test_extract_cvss_empty():
    """_extract_cvss retourne 0.0 si aucune métrique."""
    mapper = CVEMapper()
    assert mapper._extract_cvss({}) == 0.0


# ── Ligne 52 : AWAITING_ANALYSIS filtré ───────────────────────────────────

@patch("mapper.cve_mapper.requests.get")
def test_search_filters_awaiting_analysis(mock_get):
    """Les CVEs AWAITING_ANALYSIS sont filtrées même avec CVSS >= 7."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = {"vulnerabilities": [{
        "cve": {
            "id": "CVE-2022-9999", "vulnStatus": "AWAITING_ANALYSIS",
            "descriptions": [{"lang": "en", "value": "test"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.0, "vectorString": "CVSS:3.1/AV:N"}}]},
            "weaknesses": [],
        }
    }]}
    mock_get.return_value.raise_for_status = MagicMock()
    mapper = CVEMapper(rate_limit_delay=0)
    results = mapper.search_by_keyword("test", limit=5)
    assert len(results) == 0


# ── Ligne 79 : get_cve_details() liste vide ───────────────────────────────

@patch("mapper.cve_mapper.requests.get")
def test_get_cve_details_empty_response(mock_get):
    """get_cve_details() retourne {} si NVD ne trouve pas le CVE."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = {"vulnerabilities": []}
    mock_get.return_value.raise_for_status = MagicMock()
    mapper = CVEMapper(rate_limit_delay=0)
    result = mapper.get_cve_details("CVE-9999-9999")
    assert result == {}


# ── Lignes 106-108 : get_cve_details() erreur réseau ─────────────────────

@patch("mapper.cve_mapper.requests.get")
def test_get_cve_details_handles_error(mock_get):
    """get_cve_details() retourne {} en cas d'erreur."""
    mock_get.side_effect = Exception("timeout")
    mapper = CVEMapper(rate_limit_delay=0)
    result = mapper.get_cve_details("CVE-2022-0543")
    assert result == {}


# ── Lignes 112-124 : map_vulnerability() ─────────────────────────────────

@patch("mapper.cve_mapper.requests.get")
def test_map_vulnerability_with_cve_hint(mock_get):
    """map_vulnerability() utilise le CVE hint si disponible."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_NVD_RESPONSE
    mock_get.return_value.raise_for_status = MagicMock()
    mapper = CVEMapper(rate_limit_delay=0)
    vuln = {"component": "Redis", "type": "RCE", "cve_hint": "CVE-2022-0543"}
    result = mapper.map_vulnerability(vuln)
    assert len(result) == 1
    assert result[0]["cve_id"] == "CVE-2022-0543"


@patch("mapper.cve_mapper.requests.get")
def test_map_vulnerability_without_cve_hint(mock_get):
    """map_vulnerability() fait une recherche par mot-clé si pas de hint."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_NVD_RESPONSE
    mock_get.return_value.raise_for_status = MagicMock()
    mapper = CVEMapper(rate_limit_delay=0)
    vuln = {"component": "Redis", "type": "RCE", "cve_hint": None}
    result = mapper.map_vulnerability(vuln)
    assert isinstance(result, list)


# ── Lignes 128-144 : enrich_report() ─────────────────────────────────────

@patch("mapper.cve_mapper.requests.get")
def test_enrich_report_with_cves(mock_get):
    """enrich_report() enrichit les vulnérabilités avec les CVEs trouvées."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = FAKE_NVD_RESPONSE
    mock_get.return_value.raise_for_status = MagicMock()
    mapper = CVEMapper(rate_limit_delay=0)
    vulns = [{"component": "Redis", "type": "RCE", "cve_hint": "CVE-2022-0543"}]
    result = mapper.enrich_report(vulns)
    assert len(result) == 1
    assert result[0]["nvd_cves"] is not None
    assert result[0]["fallback_classification"] is None


@patch("mapper.cve_mapper.requests.get")
def test_enrich_report_fallback_when_no_cve(mock_get):
    """enrich_report() applique le fallback CWE si aucun CVE trouvé."""
    mock_get.return_value = MagicMock(status_code=200)
    mock_get.return_value.json.return_value = {"vulnerabilities": []}
    mock_get.return_value.raise_for_status = MagicMock()
    mapper = CVEMapper(rate_limit_delay=0)
    vulns = [{"component": "Redis", "type": "no auth", "cve_hint": None}]
    result = mapper.enrich_report(vulns)
    assert result[0]["nvd_cves"] == []
    assert result[0]["fallback_classification"] is not None


# ── Lignes 163-171 : _extract_cvss_vector() ──────────────────────────────

def test_extract_cvss_vector_v31():
    """_extract_cvss_vector retourne le vecteur CVSSv3.1."""
    mapper = CVEMapper()
    metrics = {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L"}}]}
    assert mapper._extract_cvss_vector(metrics) == "CVSS:3.1/AV:N/AC:L"


def test_extract_cvss_vector_empty():
    """_extract_cvss_vector retourne '' si absent."""
    mapper = CVEMapper()
    assert mapper._extract_cvss_vector({}) == ""


def test_fallback_classification_unknown():
    """_fallback_classification retourne le fallback générique si aucun mot-clé ne correspond."""
    mapper = CVEMapper()
    result = mapper._fallback_classification("UnknownService", "unknown type")
    assert result["cwe"] == "CWE-unknwon"
    assert "A05:2021" in result["owasp"]

import requests
import time
from typing import Dict, List, Optional

EPSS_API = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class ThreatIntelEnricher:
    def __init__(self):
        self._kev_cache: Optional[set] = None

    # ── EPSS ──────────────────────────────────────────────────────────────────

    def get_epss(self, cve_id: str) -> Dict:
        """Récupère le score EPSS (probabilité d'exploitation) pour un CVE."""
        try:
            resp = requests.get(EPSS_API, params={"cve": cve_id}, timeout=10)
            resp.raise_for_status()
            data = resp.json().get("data", [])
            if data:
                return {
                    "epss_score": float(data[0].get("epss", 0)),
                    "epss_percentile": float(data[0].get("percentile", 0)),
                }
        except Exception:
            pass
        return {"epss_score": None, "epss_percentile": None}

    def get_epss_batch(self, cve_ids: List[str]) -> Dict[str, Dict]:
        """Récupère les scores EPSS pour plusieurs CVEs en une seule requête."""
        if not cve_ids:
            return {}
        try:
            cve_param = ",".join(cve_ids)
            resp = requests.get(EPSS_API, params={"cve": cve_param}, timeout=15)
            resp.raise_for_status()
            results = {}
            for item in resp.json().get("data", []):
                results[item["cve"]] = {
                    "epss_score": float(item.get("epss", 0)),
                    "epss_percentile": float(item.get("percentile", 0)),
                }
            return results
        except Exception:
            return {}

    # ── CISA KEV ──────────────────────────────────────────────────────────────

    def _load_kev(self) -> set:
        """Charge le catalogue CISA KEV (mise en cache)."""
        if self._kev_cache is not None:
            return self._kev_cache
        try:
            resp = requests.get(CISA_KEV_URL, timeout=15)
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])
            self._kev_cache = {v["cveID"] for v in vulns}
        except Exception:
            self._kev_cache = set()
        return self._kev_cache

    def is_in_kev(self, cve_id: str) -> bool:
        """Vérifie si un CVE est dans le catalogue CISA KEV (exploité activement)."""
        return cve_id in self._load_kev()

    def get_kev_count(self) -> int:
        return len(self._load_kev())

    # ── Enrichissement complet ─────────────────────────────────────────────────

    def enrich(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Enrichit chaque vulnérabilité avec EPSS + CISA KEV."""
        # Collecte tous les CVE hints valides
        cve_ids = [
            v["cve_hint"] for v in vulnerabilities
            if v.get("cve_hint") and str(v["cve_hint"]).startswith("CVE-")
        ]

        # Un seul appel batch EPSS
        epss_data = self.get_epss_batch(cve_ids) if cve_ids else {}

        for vuln in vulnerabilities:
            cve = vuln.get("cve_hint", "")
            if cve and cve.startswith("CVE-"):
                epss = epss_data.get(cve, {})
                vuln["epss_score"] = epss.get("epss_score")
                vuln["epss_percentile"] = epss.get("epss_percentile")
                vuln["in_cisa_kev"] = self.is_in_kev(cve)
            else:
                vuln["epss_score"] = None
                vuln["epss_percentile"] = None
                vuln["in_cisa_kev"] = False

            # Priorité finale combinée CVSS + EPSS + KEV
            vuln["threat_priority"] = self._compute_priority(vuln)

        return sorted(vulnerabilities, key=lambda v: v["threat_priority"], reverse=True)

    def _compute_priority(self, vuln: Dict) -> float:
        """Score de priorité combiné : CVSS (50%) + EPSS (30%) + KEV (20%)."""
        cvss = float(vuln.get("cvss_score") or 0) / 10
        epss = float(vuln.get("epss_score") or 0)
        kev = 1.0 if vuln.get("in_cisa_kev") else 0.0
        return round(cvss * 0.5 + epss * 0.3 + kev * 0.2, 3)

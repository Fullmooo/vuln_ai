import time
import requests
from typing import List, Dict, Optional


NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Mapping de fallback CWE/OWASP pour les vulnérabilités sans CVE (Q9)
NO_CVE_CLASSIFICATIONS = {
    "jwt":          {"cwe": "CWE-347", "owasp": "A02:2021 — Cryptographic Failures"},
    "http basic":   {"cwe": "CWE-522", "owasp": "A07:2021 — Identification and Authentication Failures"},
    "flat network": {"cwe": "CWE-1008", "owasp": "A05:2021 — Security Misconfiguration"},
    "redis":        {"cwe": "CWE-306", "owasp": "A07:2021 — Identification and Authentication Failures"},
    "ssh password": {"cwe": "CWE-521", "owasp": "A07:2021 — Identification and Authentication Failures"},
    "credentials":  {"cwe": "CWE-798", "owasp": "A02:2021 — Cryptographic Failures"},
    "tls 1.2":      {"cwe": "CWE-326", "owasp": "A02:2021 — Cryptographic Failures"},
    "no waf":       {"cwe": "CWE-693", "owasp": "A05:2021 — Security Misconfiguration"},
}


class CVEMapper:
    def __init__(self, api_key: Optional[str] = None, rate_limit_delay: float = 0.6):
        self.api_key = api_key
        self.headers = {"apiKey": api_key} if api_key else {}
        self.rate_limit_delay = rate_limit_delay

    def search_by_keyword(self, keyword: str, limit: int = 5) -> List[Dict]:
        """Interroge l'API NVD avec un mot-clé et des filtres de pertinence (Q8)."""
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": limit,
            "noRejected": "",
        }

        try:
            resp = requests.get(NVD_API_BASE, params=params, headers=self.headers, timeout=15)
            resp.raise_for_status()
            data = resp.json()
            cves = data.get("vulnerabilities", [])

            results = []
            for item in cves:
                cve = item.get("cve", {})
                cve_id = cve.get("id", "")
                metrics = cve.get("metrics", {})
                cvss_score = self._extract_cvss(metrics)

                # Filtre : score minimum 7.0 et statut ANALYZED (Q8)
                if cvss_score < 7.0:
                    continue
                if cve.get("vulnStatus", "") == "AWAITING_ANALYSIS":
                    continue

                descriptions = cve.get("descriptions", [])
                description = next((d["value"] for d in descriptions if d["lang"] == "en"), "")

                results.append({
                    "cve_id": cve_id,
                    "cvss_score": cvss_score,
                    "description": description[:300],
                    "status": cve.get("vulnStatus", ""),
                })

            time.sleep(self.rate_limit_delay)
            return results

        except Exception as e:
            print(f"  [NVD] Erreur pour '{keyword}': {e}")
            return []

    def get_cve_details(self, cve_id: str) -> Dict:
        """Récupère les détails complets d'un CVE spécifique."""
        try:
            resp = requests.get(NVD_API_BASE, params={"cveId": cve_id}, headers=self.headers, timeout=15)
            resp.raise_for_status()
            data = resp.json()
            items = data.get("vulnerabilities", [])
            if not items:
                return {}

            cve = items[0].get("cve", {})
            metrics = cve.get("metrics", {})
            cvss_score = self._extract_cvss(metrics)
            cvss_vector = self._extract_cvss_vector(metrics)

            descriptions = cve.get("descriptions", [])
            description = next((d["value"] for d in descriptions if d["lang"] == "en"), "")

            weaknesses = cve.get("weaknesses", [])
            cwe_ids = []
            for w in weaknesses:
                for desc in w.get("description", []):
                    if desc.get("value", "").startswith("CWE-"):
                        cwe_ids.append(desc["value"])

            time.sleep(self.rate_limit_delay)
            return {
                "cve_id": cve_id,
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "cwe_ids": cwe_ids,
                "description": description[:500],
                "status": cve.get("vulnStatus", ""),
            }

        except Exception as e:
            print(f"  [NVD] Erreur pour '{cve_id}': {e}")
            return {}

    def map_vulnerability(self, vuln: dict) -> List[Dict]:
        """Trouve les CVE correspondant à une vulnérabilité (composant + version + type)."""
        component = vuln.get("component", "")
        cve_hint = vuln.get("cve_hint")

        # Si le LLM a déjà suggéré un CVE, on le vérifie directement
        if cve_hint and cve_hint.startswith("CVE-"):
            details = self.get_cve_details(cve_hint)
            if details:
                return [details]

        # Sinon on cherche par mot-clé (composant + type)
        vuln_type = vuln.get("type", "")
        keyword = f"{component} {vuln_type}"[:80]
        return self.search_by_keyword(keyword, limit=3)

    def enrich_report(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Enrichit chaque vulnérabilité avec ses CVE mappées depuis NVD."""
        enriched = []
        for vuln in vulnerabilities:
            component = vuln.get("component", "")
            cves = self.map_vulnerability(vuln)

            # Si aucun CVE trouvé, on applique le fallback CWE/OWASP (Q9)
            if not cves:
                fallback = self._fallback_classification(component, vuln.get("type", ""))
                vuln["nvd_cves"] = []
                vuln["fallback_classification"] = fallback
            else:
                vuln["nvd_cves"] = cves
                vuln["fallback_classification"] = None

            enriched.append(vuln)

        return enriched

    def _extract_cvss(self, metrics: dict) -> float:
        """Extrait le score CVSS v3 depuis les métriques NVD."""
        for key in ("cvssMetricV31", "cvssMetricV30"):
            items = metrics.get(key, [])
            if items:
                return items[0].get("cvssData", {}).get("baseScore", 0.0)
        # Fallback CVSS v2
        items = metrics.get("cvssMetricV2", [])
        if items:
            return items[0].get("cvssData", {}).get("baseScore", 0.0)
        return 0.0

    def _extract_cvss_vector(self, metrics: dict) -> str:
        for key in ("cvssMetricV31", "cvssMetricV30"):
            items = metrics.get(key, [])
            if items:
                return items[0].get("cvssData", {}).get("vectorString", "")
        return ""

    def _fallback_classification(self, component: str, vuln_type: str) -> Dict:
        """Retourne une classification CWE/OWASP pour les vulnérabilités sans CVE (Q9)."""
        text = (component + " " + vuln_type).lower()
        for keyword, classification in NO_CVE_CLASSIFICATIONS.items():
            if keyword in text:
                return classification
        return {"cwe": "CWE-unknwon", "owasp": "A05:2021 — Security Misconfiguration"}

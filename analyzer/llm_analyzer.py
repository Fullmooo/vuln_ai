import json
import ollama
from typing import Dict
from parser.arch_parser import Architecture

# ─────────────────────────────────────────────
# Étape 1.2 — Prompt système amélioré
# ─────────────────────────────────────────────
#
# Améliorations par rapport au template de base du TP :
#   1. JSON schema explicite avec tous les champs attendus
#   2. Champs supplémentaires : cvss_score, cwe_id, cve_hint, mitre_technique, confidence
#   3. Instruction chain-of-thought (raisonnement avant output)
#   4. Exemple few-shot d'une bonne vulnérabilité
#   5. Champ confidence pour filtrer les hallucinations (Q5)
#   6. Contexte médical/RGPD pour prioriser les risques réels
#
SYSTEM_PROMPT = """Tu es un expert en cybersécurité senior spécialisé dans les audits d'architecture
et l'identification de vulnérabilités. Tu as une connaissance approfondie de l'OWASP Top 10,
des CVE/CWE, du framework MITRE ATT&CK, et des normes HIPAA/RGPD pour les systèmes de santé.

MISSION :
Analyser la description d'une architecture informatique et produire un rapport de sécurité
structuré en JSON. Sois exhaustif, technique et précis. Ne te limite pas aux vulnérabilités
évidentes — cherche aussi les problèmes de configuration, les risques de chaîne d'attaque
et les vulnérabilités logiques.

RAISONNEMENT (chain-of-thought) :
Avant de produire le JSON, analyse mentalement chaque couche de l'architecture :
1. Couche exposition (ports, protocoles, authentification)
2. Couche applicative (versions, désérialisation, injections)
3. Couche données (credentials, chiffrement, accès)
4. Couche infrastructure (segmentation, supervision, patches)
5. Risques de chaîne (comment combiner plusieurs failles pour un impact maximal)

FORMAT DE SORTIE — JSON strict, structure exacte :
{
  "vulnerabilities": [
    {
      "id": "VULN-001",
      "component": "nom du composant affecté",
      "type": "type de vulnérabilité (RCE, SQLi, SSRF, Deserialization, etc.)",
      "severity": "CRITICAL | HIGH | MEDIUM | LOW",
      "cvss_score": 9.8,
      "cwe_id": "CWE-502",
      "cve_hint": "CVE-2023-XXXXX ou null si inconnu",
      "description": "explication technique détaillée de la faille",
      "attack_vector": "comment exploiter concrètement cette vulnérabilité",
      "mitre_technique": "T1190 — Exploit Public-Facing Application",
      "affected_data": "type de données exposées (données médicales, credentials, etc.)",
      "confidence": 0.95
    }
  ],
  "attack_chains": [
    {
      "title": "nom du scénario de chaîne d'attaque",
      "steps": ["VULN-001", "VULN-003", "VULN-007"],
      "impact": "description de l'impact final"
    }
  ],
  "risk_score": 87,
  "risk_justification": "explication du score global",
  "summary": "synthèse exécutive en 3-5 phrases"
}

RÈGLES IMPORTANTES :
- confidence doit être entre 0.0 et 1.0. N'inclus une vulnérabilité que si confidence >= 0.7.
- cvss_score doit refléter le vecteur CVSS v3 réel (AV:N/AC:L/PR:N/UI:N = score maximal).
- Identifie AU MINIMUM 8 vulnérabilités distinctes.
- Les vulnérabilités de configuration comptent (credentials en clair, absence d'auth, TLS obsolète).
- Réponds UNIQUEMENT en JSON valide, sans texte avant ni après.

EXEMPLE D'UNE BONNE VULNÉRABILITÉ (few-shot) :
{
  "id": "VULN-001",
  "component": "Mirth Connect 4.4.0",
  "type": "RCE non authentifié",
  "severity": "CRITICAL",
  "cvss_score": 9.8,
  "cwe_id": "CWE-502",
  "cve_hint": "CVE-2023-43208",
  "description": "Mirth Connect 4.4.0 est vulnérable à une exécution de code à distance non authentifiée via la désérialisation Java non sécurisée dans l'endpoint /api/server. Un attaquant peut envoyer un payload Java sérialisé malveillant sans authentification.",
  "attack_vector": "POST /api/server avec payload ysoserial/CommonsCollections. Exploitable depuis Internet si le port 8080 est accessible via proxy.",
  "mitre_technique": "T1190 — Exploit Public-Facing Application",
  "affected_data": "Accès complet au serveur d'intégration, données HL7/FHIR des dossiers médicaux",
  "confidence": 0.98
}
"""


class LLMAnalyzer:
    def __init__(self, model: str = "llama3.1", max_tokens: int = 4096):
        self.model = model
        self.max_tokens = max_tokens

    def analyze(self, architecture: Architecture) -> Dict:
        user_message = f"""Analyse l'architecture suivante et produis le rapport de sécurité JSON :

ARCHITECTURE : {architecture.name}
TOPOLOGIE RÉSEAU : {architecture.network_topology}

DESCRIPTION COMPLÈTE :
{architecture.raw_description}

COMPOSANTS IDENTIFIÉS :
{self._format_components(architecture)}

Produis maintenant le JSON complet avec toutes les vulnérabilités identifiées."""

        response = ollama.chat(
            model=self.model,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_message},
            ],
            options={"temperature": 0.2, "num_predict": self.max_tokens},
        )

        raw = response["message"]["content"].strip()

        if not raw.startswith("{"):
            start = raw.find("{")
            end = raw.rfind("}") + 1
            raw = raw[start:end]

        result = json.loads(raw)

        # Filtrage des vulnérabilités sous le seuil de confiance (Q5)
        result["vulnerabilities"] = [
            v for v in result.get("vulnerabilities", [])
            if v.get("confidence", 1.0) >= 0.7
        ]

        return result

    def _format_components(self, architecture: Architecture) -> str:
        lines = []
        for c in architecture.components:
            line = f"- [{c.type.upper()}] {c.name}"
            if c.version:
                line += f" v{c.version}"
            line += f" | exposition: {c.exposure}"
            if c.misconfigurations:
                line += f" | problèmes: {', '.join(c.misconfigurations)}"
            lines.append(line)
        return "\n".join(lines)

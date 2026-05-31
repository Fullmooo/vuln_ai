import json
import ollama
from pydantic import BaseModel
from typing import List, Dict
from parser.arch_parser import Architecture


class AttackStep(BaseModel):
    phase: str
    technique_id: str
    description: str
    tools: List[str] = []
    iocs: List[str] = []


class AttackScenario(BaseModel):
    title: str
    objective: str
    threat_actor: str
    kill_chain_steps: List[AttackStep]
    prerequisites: List[str] = []
    impact: str
    detection_difficulty: str
    cves_used: List[str] = []


SCENARIO_PROMPT = """Tu es un expert en tests de pénétration et en modélisation de menaces.
Tu dois générer des scénarios d'attaque réalistes basés sur le framework MITRE ATT&CK.

Pour chaque scénario, produis un JSON avec cette structure exacte :
{
  "scenarios": [
    {
      "title": "titre du scénario",
      "objective": "ce que l'attaquant cherche à obtenir",
      "threat_actor": "profil de l'attaquant (opportuniste, APT, insider...)",
      "prerequisites": ["condition 1", "condition 2"],
      "impact": "impact sur CIA (Confidentiality, Integrity, Availability)",
      "detection_difficulty": "LOW | MEDIUM | HIGH",
      "cves_used": ["CVE-2023-43208"],
      "kill_chain_steps": [
        {
          "phase": "Initial Access",
          "technique_id": "T1190",
          "description": "description technique détaillée de l'étape",
          "tools": ["outil1", "outil2"],
          "iocs": ["indicateur1", "indicateur2"]
        }
      ]
    }
  ]
}

RÈGLES :
- Génère exactement 3 scénarios correspondant aux lettres A, B, C fournis.
- Chaque scénario doit avoir au minimum 4 étapes dans la kill chain.
- Les technique_id doivent être des IDs MITRE ATT&CK valides (T1xxx).
- Les IOCs doivent être des indicateurs réalistes (patterns de logs, fichiers créés, connexions réseau).
- Réponds UNIQUEMENT en JSON valide, sans texte avant ni après.
"""

# Les 3 scénarios définis dans le TP
SCENARIOS_DEFINITION = """
Génère les 3 scénarios d'attaque suivants pour l'architecture MediConnect Corp :

SCÉNARIO A — Compromission totale via Mirth Connect + Pickle
- Objectif : accès root + exfiltration des dossiers médicaux
- Point d'entrée : CVE-2023-43208 (Mirth Connect RCE non authentifié)
- Étapes : RCE -> découverte service Pickle interne -> injection payload -> accès DB -> exfiltration S3
- Impact : Violation RGPD/HIPAA, fuite de données de santé, prise de contrôle totale

SCÉNARIO B — Exfiltration via SSRF + wkhtmltopdf
- Objectif : accès aux ressources internes et credentials cloud
- Point d'entrée : endpoint de génération PDF (CVE-2022-35583, wkhtmltopdf SSRF)
- Étapes : SSRF -> accès metadata AWS -> vol credentials IAM -> accès bucket S3
- Impact : exfiltration des données S3, pivot vers d'autres services AWS

SCÉNARIO C — Escalade de privilèges via Redis non authentifié
- Objectif : persistance et mouvement latéral
- Point d'entrée : Redis 6.0 sans authentification (CVE-2022-0543, port 6379)
- Étapes : connexion Redis -> injection cron via CONFIG SET -> reverse shell -> accès DB MySQL
- Impact : persistance, accès aux données applicatives, mouvement latéral
"""


class AttackScenarioGenerator:
    def __init__(self, model: str = "llama3.1"):
        self.model = model

    def generate(self, vulnerabilities: List[Dict], architecture: Architecture) -> List[AttackScenario]:
        vuln_summary = "\n".join([
            f"- {v.get('id')}: {v.get('component')} — {v.get('type')} (CVE: {v.get('cve_hint', 'N/A')})"
            for v in vulnerabilities[:10]
        ])

        user_message = f"""Architecture cible : {architecture.name}

Vulnérabilités identifiées :
{vuln_summary}

{SCENARIOS_DEFINITION}

Produis maintenant le JSON avec les 3 scénarios complets."""

        response = ollama.chat(
            model=self.model,
            messages=[
                {"role": "system", "content": SCENARIO_PROMPT},
                {"role": "user", "content": user_message},
            ],
            options={"temperature": 0.3, "num_predict": 4096},
        )

        raw = response["message"]["content"].strip()
        if not raw.startswith("{"):
            start = raw.find("{")
            end = raw.rfind("}") + 1
            raw = raw[start:end]

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            # Tentative de récupération du JSON tronqué
            last_brace = raw.rfind("},")
            if last_brace > 0:
                raw = raw[:last_brace + 1] + "]}"
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                data = {"scenarios": []}

        scenarios = []
        for s in data.get("scenarios", []):
            try:
                steps = [AttackStep(**step) for step in s.get("kill_chain_steps", [])]
                scenarios.append(AttackScenario(
                    title=s["title"],
                    objective=s["objective"],
                    threat_actor=s.get("threat_actor", ""),
                    kill_chain_steps=steps,
                    prerequisites=s.get("prerequisites", []),
                    impact=s["impact"],
                    detection_difficulty=s.get("detection_difficulty", "MEDIUM"),
                    cves_used=s.get("cves_used", []),
                ))
            except Exception:
                pass
        return scenarios

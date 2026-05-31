import json
import ollama
from pydantic import BaseModel
from typing import List, Dict


class Mitigation(BaseModel):
    vulnerability_id: str
    title: str
    type: str
    priority: str
    effort: str
    description: str
    implementation_steps: List[str] = []
    verification: str
    references: List[str] = []


MITIGATION_PROMPT = """Tu es un expert en sécurité défensive. Tu dois générer des mitigations
SPÉCIFIQUES et ACTIONNABLES pour chaque vulnérabilité fournie.

FORMAT DE SORTIE — JSON strict :
{
  "mitigations": [
    {
      "vulnerability_id": "VULN-001",
      "title": "titre court de la mitigation",
      "type": "Patch | Config | Architecture | Monitoring",
      "priority": "IMMEDIATE | SHORT_TERM | LONG_TERM",
      "effort": "LOW | MEDIUM | HIGH",
      "description": "description concrète de l'action à effectuer",
      "implementation_steps": [
        "1. Commande ou action précise",
        "2. Commande ou action précise"
      ],
      "verification": "commande exacte pour vérifier que la mitigation est efficace",
      "references": ["CVE-XXXX", "https://lien-officiel"]
    }
  ]
}

RÈGLE CRITIQUE — Mitigations SPÉCIFIQUES uniquement (Q13) :
- INTERDIT : "mettre à jour les logiciels", "configurer correctement"
- OBLIGATOIRE : version cible précise, commandes exactes, résultat attendu

EXEMPLE D'UNE BONNE MITIGATION (few-shot) :
Mauvaise : "Ajouter une authentification à Redis"
Bonne :
{
  "vulnerability_id": "VULN-Redis",
  "title": "Activer l'authentification Redis par mot de passe",
  "type": "Config",
  "priority": "IMMEDIATE",
  "effort": "LOW",
  "description": "Redis 6.0 expose un accès sans authentification sur le port 6379. Ajouter requirepass bloque tout accès non autorisé.",
  "implementation_steps": [
    "1. Editer /etc/redis/redis.conf : ajouter 'requirepass VotreMotDePasseFort!'",
    "2. Restreindre le bind : modifier 'bind 127.0.0.1' pour interdire l'accès externe",
    "3. Redemarrer le service : systemctl restart redis",
    "4. Mettre a jour la configuration applicative avec le nouveau mot de passe"
  ],
  "verification": "redis-cli -h 127.0.0.1 ping => doit retourner NOAUTH; redis-cli -h 127.0.0.1 -a VotreMotDePasseFort! ping => PONG",
  "references": ["CVE-2022-0543", "https://redis.io/docs/management/security/"]
}

Réponds UNIQUEMENT en JSON valide, sans texte avant ni après.
"""


class MitigationGenerator:
    def __init__(self, model: str = "llama3.1"):
        self.model = model

    def generate(self, vulnerabilities: List[Dict]) -> List[Mitigation]:
        vuln_list = "\n".join([
            f"- {v.get('id')}: [{v.get('severity')}] {v.get('component')} — {v.get('type')} "
            f"(CVE: {v.get('cve_hint', 'N/A')}, CVSS: {v.get('cvss_score', '?')})"
            for v in vulnerabilities
        ])

        user_message = f"""Génère des mitigations spécifiques et actionnables pour ces vulnérabilités :

{vuln_list}

Priorise les vulnérabilités CRITICAL et HIGH en IMMEDIATE.
Fournis des commandes exactes et vérifiables pour chaque mitigation."""

        response = ollama.chat(
            model=self.model,
            messages=[
                {"role": "system", "content": MITIGATION_PROMPT},
                {"role": "user", "content": user_message},
            ],
            options={"temperature": 0.1, "num_predict": 4096},
        )

        raw = response["message"]["content"].strip()
        if not raw.startswith("{"):
            start = raw.find("{")
            end = raw.rfind("}") + 1
            raw = raw[start:end]

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            # Llama produit parfois du JSON tronqué — on extrait les objets valides
            data = {"mitigations": self._extract_partial_mitigations(raw)}

        results = []
        for m in data.get("mitigations", []):
            try:
                results.append(Mitigation(**m))
            except Exception:
                pass
        return results

    def _extract_partial_mitigations(self, raw: str) -> list:
        """Extrait les objets JSON valides un par un depuis une réponse malformée."""
        mitigations = []
        depth = 0
        start = None
        for i, ch in enumerate(raw):
            if ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start is not None:
                    fragment = raw[start:i + 1]
                    try:
                        obj = json.loads(fragment)
                        if "vulnerability_id" in obj or "title" in obj:
                            mitigations.append(obj)
                    except json.JSONDecodeError:
                        pass
                    start = None
        return mitigations

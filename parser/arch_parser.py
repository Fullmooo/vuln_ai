import json
import ollama
from pydantic import BaseModel
from typing import List, Optional


class Component(BaseModel):
    name: str
    type: str
    version: Optional[str] = None
    exposure: str
    technologies: List[str] = []
    misconfigurations: List[str] = []


class Architecture(BaseModel):
    name: str
    components: List[Component]
    network_topology: str
    raw_description: str


PARSER_PROMPT = """Tu es un expert en architecture informatique. Ton rôle est d'extraire
les composants techniques d'une description textuelle et de les structurer en JSON.

FORMAT DE SORTIE — JSON strict :
{
  "name": "nom de l'organisation ou du système",
  "network_topology": "description courte de la topologie réseau (flat, segmenté, DMZ...)",
  "components": [
    {
      "name": "nom exact du composant",
      "type": "web | api | service | db | cache | storage | infra",
      "version": "version exacte ou null",
      "exposure": "internet | internal | dmz",
      "technologies": ["liste", "des", "technologies"],
      "misconfigurations": ["liste des mauvaises configurations explicitement mentionnées"]
    }
  ]
}

RÈGLES :
- Crée un composant par service/logiciel distinct.
- misconfigurations = problèmes explicitement visibles dans la description (pas d'inférences).
- exposure = internet si accessible depuis Internet, internal sinon.
- Réponds UNIQUEMENT en JSON valide, sans texte avant ni après.
"""


class ArchitectureParser:
    def __init__(self, model: str = "llama3.1"):
        self.model = model

    def parse(self, description: str) -> Architecture:
        response = ollama.chat(
            model=self.model,
            messages=[
                {"role": "system", "content": PARSER_PROMPT},
                {"role": "user", "content": f"Extrais les composants de cette architecture :\n\n{description}"},
            ],
            options={"temperature": 0.1},
        )

        raw = response["message"]["content"].strip()

        if not raw.startswith("{"):
            start = raw.find("{")
            end = raw.rfind("}") + 1
            raw = raw[start:end]

        data = json.loads(raw)

        return Architecture(
            name=data["name"],
            components=[Component(**c) for c in data["components"]],
            network_topology=data["network_topology"],
            raw_description=description,
        )

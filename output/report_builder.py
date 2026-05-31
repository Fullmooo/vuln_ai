import json
from typing import Dict
from pathlib import Path
from datetime import datetime
from jinja2 import Template


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>Rapport de Vulnérabilités — {{ name }}</title>
<style>
  body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
  h1 { color: #c0392b; }
  h2 { color: #2c3e50; border-bottom: 2px solid #2c3e50; padding-bottom: 6px; }
  .summary { background: #fff; padding: 20px; border-left: 5px solid #2c3e50; margin-bottom: 30px; }
  .risk-score { font-size: 2em; font-weight: bold; color: #c0392b; }
  table { width: 100%; border-collapse: collapse; background: #fff; margin-bottom: 30px; }
  th { background: #2c3e50; color: white; padding: 10px; text-align: left; }
  td { padding: 10px; border-bottom: 1px solid #ddd; vertical-align: top; }
  tr:hover { background: #f0f0f0; }
  .CRITICAL { background: #e74c3c; color: white; padding: 3px 8px; border-radius: 4px; font-weight: bold; }
  .HIGH     { background: #e67e22; color: white; padding: 3px 8px; border-radius: 4px; }
  .MEDIUM   { background: #f39c12; color: white; padding: 3px 8px; border-radius: 4px; }
  .LOW      { background: #27ae60; color: white; padding: 3px 8px; border-radius: 4px; }
  .chain { background: #fef9e7; border: 1px solid #f39c12; padding: 15px; margin-bottom: 15px; border-radius: 6px; }
  .meta { color: #7f8c8d; font-size: 0.85em; }
</style>
</head>
<body>
<h1>Rapport de Vulnérabilités — {{ name }}</h1>
<p class="meta">Généré le {{ date }} | Topologie : {{ topology }}</p>

<div class="summary">
  <strong>Synthèse exécutive</strong><br>{{ summary }}<br><br>
  <span class="risk-score">Score de risque global : {{ risk_score }}/100</span><br>
  <em>{{ risk_justification }}</em>
</div>

<h2>Vulnérabilités identifiées ({{ vulns|length }})</h2>
<table>
  <tr>
    <th>ID</th><th>Composant</th><th>Type</th><th>Sévérité</th>
    <th>CVSS</th><th>CVE / CWE</th><th>Description</th>
  </tr>
  {% for v in vulns %}
  <tr>
    <td>{{ v.id }}</td>
    <td><strong>{{ v.component }}</strong></td>
    <td>{{ v.type }}</td>
    <td><span class="{{ v.severity }}">{{ v.severity }}</span></td>
    <td>{{ v.cvss_score }}</td>
    <td>
      {% if v.cve_hint %}{{ v.cve_hint }}<br>{% endif %}
      {{ v.cwe_id or '' }}
    </td>
    <td>
      {{ v.description }}<br>
      <span class="meta">Vecteur : {{ v.attack_vector }}</span><br>
      <span class="meta">MITRE : {{ v.mitre_technique or '-' }}</span>
    </td>
  </tr>
  {% endfor %}
</table>

{% if scenarios %}
<h2>Scénarios d'attaque — Kill Chain MITRE ATT&CK</h2>
{% for s in scenarios %}
<div class="chain" style="background:#fdf2f2; border-color:#e74c3c; margin-bottom:25px;">
  <table style="width:100%; margin-bottom:8px; background:transparent;">
    <tr>
      <td><strong style="font-size:1.1em; color:#c0392b;">{{ loop.index0 | scenario_letter }} — {{ s.title }}</strong></td>
      <td style="text-align:right;">
        <span class="{{ s.detection_difficulty == 'HIGH' and 'HIGH' or s.detection_difficulty == 'MEDIUM' and 'MEDIUM' or 'LOW' }}">
          Detection : {{ s.detection_difficulty }}
        </span>
      </td>
    </tr>
  </table>
  <p><strong>Objectif :</strong> {{ s.objective }}</p>
  <p><strong>Acteur :</strong> {{ s.threat_actor }} &nbsp;|&nbsp; <strong>CVEs :</strong> {{ s.cves_used | join(', ') or 'N/A' }}</p>
  <p><strong>Impact :</strong> {{ s.impact }}</p>

  <strong>Kill Chain :</strong>
  <table style="margin-top:8px;">
    <tr>
      <th style="width:140px;">Phase</th>
      <th style="width:120px;">Technique</th>
      <th>Description</th>
      <th style="width:180px;">Outils</th>
      <th style="width:180px;">IOCs</th>
    </tr>
    {% for step in s.kill_chain_steps %}
    <tr>
      <td><strong>{{ step.phase }}</strong></td>
      <td><code>{{ step.technique_id }}</code></td>
      <td>{{ step.description }}</td>
      <td class="meta">{{ step.tools | join(', ') }}</td>
      <td class="meta">{{ step.iocs | join('<br>') }}</td>
    </tr>
    {% endfor %}
  </table>
</div>
{% endfor %}
{% endif %}

{% if mitigations %}
<h2>Mitigations priorisées</h2>
<table>
  <tr>
    <th>Vulnérabilité</th><th>Titre</th><th>Type</th>
    <th>Priorité</th><th>Effort</th><th>Vérification</th>
  </tr>
  {% for m in mitigations %}
  <tr>
    <td>{{ m.vulnerability_id }}</td>
    <td>
      <strong>{{ m.title }}</strong><br>
      <span class="meta">{{ m.description }}</span><br>
      {% if m.implementation_steps %}
      <ol style="margin:6px 0 0 16px; font-size:0.85em;">
        {% for step in m.implementation_steps %}<li>{{ step }}</li>{% endfor %}
      </ol>
      {% endif %}
    </td>
    <td>{{ m.type }}</td>
    <td><span class="{{ m.priority == 'IMMEDIATE' and 'CRITICAL' or m.priority == 'SHORT_TERM' and 'HIGH' or 'MEDIUM' }}">{{ m.priority }}</span></td>
    <td>{{ m.effort }}</td>
    <td class="meta"><code>{{ m.verification }}</code></td>
  </tr>
  {% endfor %}
</table>
{% endif %}

</body>
</html>"""


class ReportBuilder:
    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)

    def build_json(self, data: Dict, filename: str) -> Path:
        path = self.output_dir / filename
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return path

    def build_html(self, data: Dict, arch_name: str, topology: str, filename: str) -> Path:
        vulns = sorted(
            data.get("vulnerabilities", []),
            key=lambda v: v.get("cvss_score", 0),
            reverse=True,
        )
        from jinja2 import Environment
        env = Environment()
        env.filters["scenario_letter"] = lambda i: chr(65 + i)  # 0->A, 1->B, 2->C
        template = env.from_string(HTML_TEMPLATE)
        html = template.render(
            name=arch_name,
            date=datetime.now().strftime("%d/%m/%Y %H:%M"),
            topology=topology,
            summary=data.get("summary", ""),
            risk_score=data.get("risk_score", "N/A"),
            risk_justification=data.get("risk_justification", ""),
            vulns=vulns,
            chains=data.get("attack_chains", []),
            scenarios=data.get("attack_scenarios", []),
            mitigations=data.get("mitigations", []),
        )
        path = self.output_dir / filename
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return path

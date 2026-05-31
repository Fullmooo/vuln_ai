# VulnAI - Systeme de Gestion de Vulnerabilites pilote par l'IA

Projet TP3 - Analyse automatisee d'architectures informatiques par LLM.
A partir d'une description textuelle d'architecture, le systeme identifie les vulnerabilites,
les mappe aux CVEs officielles, genere des scenarios d'attaque MITRE ATT&CK et propose des mitigations.

---

## Prerequis

- Python 3.10+
- [Ollama](https://ollama.com) installe avec le modele `llama3.1`

```bash
ollama pull llama3.1
```

---

## Installation

```bash
git clone https://github.com/Fullmooo/vuln_ai
cd vuln_ai
pip install -r requirements.txt
```

---

## Configuration

Toute la configuration est dans `config.yaml` :

```yaml
llm:
  provider: ollama
  model: llama3.1
  max_tokens: 4096

nvd:
  api_key: ""        # Optionnel - augmente le rate limit NVD
  min_cvss_score: 7.0

output:
  report_dir: ./reports
```

Aucune cle API n'est necessaire pour un usage de base.
Pour augmenter le rate limit NVD (50 req/s au lieu de 5), obtenez une cle gratuite sur nvd.nist.gov.

---

## Utilisation

### Pipeline complet (terminal)

```bash
python main.py
```

Le pipeline execute 5 etapes :
1. Parsing de l'architecture (`data/mediconnect_architecture.txt`)
2. Analyse LLM - identification des vulnerabilites
3. Mapping CVE via API NVD + enrichissement EPSS/CISA KEV
4. Generation des scenarios d'attaque MITRE ATT&CK
5. Generation des mitigations priorisees

Rapports generes dans `reports/` :
- `mediconnect_report.json` - donnees brutes
- `mediconnect_report.html` - rapport lisible dans un navigateur

### Interface web (bonus)

```bash
python -m streamlit run app.py
```

Ouvre automatiquement `http://localhost:8501` avec 4 onglets :
- Vulnerabilites - liste avec severite, CVSS, CVE
- Threat Intel - scores EPSS et badges CISA KEV
- Scenarios d'attaque - kill chain MITRE ATT&CK
- Mitigations - etapes numerotees avec commandes de verification

### Mapping CVE seul

```bash
python -m mapper.cve_database
```

Interroge l'API NVD pour les composants prioritaires de MediConnect et affiche le tableau enrichi.

---

## Tests unitaires

```bash
python -m pytest tests/ -v --cov=parser --cov=analyzer --cov=mapper --cov=intelligence --cov=output --cov=mitigations --cov=scenarios --cov-config=setup.cfg --cov-report=term-missing
```

Resultat attendu : 67 tests passes, couverture 99%.

---

## Structure du projet

```
vuln_ai/
├── main.py                        # Point d'entree du pipeline
├── app.py                         # Interface web Streamlit (bonus)
├── config.yaml                    # Configuration LLM et API
├── requirements.txt
├── setup.cfg                      # Configuration pytest/coverage
│
├── parser/
│   └── arch_parser.py             # Parsing LLM de l'architecture
│
├── analyzer/
│   └── llm_analyzer.py            # Analyse securite par LLM + prompt systeme
│
├── mapper/
│   ├── cve_mapper.py              # Mapping CVE via API NVD
│   └── cve_database.py            # Script de construction de la base CVE
│
├── intelligence/
│   └── threat_intel.py            # Enrichissement EPSS + CISA KEV (bonus)
│
├── scenarios/
│   └── attack_gen.py              # Generation de scenarios MITRE ATT&CK
│
├── mitigations/
│   └── mitigation_gen.py          # Generation de mitigations priorisees
│
├── output/
│   └── report_builder.py          # Construction rapports JSON et HTML
│
├── data/
│   └── mediconnect_architecture.txt  # Description de l'architecture cible
│
├── reports/                       # Rapports generes (cree automatiquement)
│
└── tests/
    ├── test_arch_parser.py
    ├── test_llm_analyzer.py
    ├── test_cve_mapper.py
    ├── test_threat_intel.py
    ├── test_report_builder.py
    ├── test_attack_gen.py
    └── test_mitigation_gen.py
```

---

## Architecture cible analysee

MediConnect Corp - plateforme SaaS de gestion de dossiers medicaux (fictive).
Description complete dans `data/mediconnect_architecture.txt`.

---

## Fonctionnalites bonus implementees

| Bonus | Points | Description |
|---|---|---|
| Interface web Streamlit | +3 pts | Dashboard interactif avec 4 onglets |
| EPSS + CISA KEV | +3 pts | Enrichissement threat intelligence gratuit |
| Tests unitaires >60% | +2 pts | 67 tests, couverture 99% |

---

## Dependances principales

| Package | Role |
|---|---|
| ollama | SDK LLM local (Llama 3.1) |
| requests | Appels API NVD, EPSS, CISA |
| pydantic | Validation des structures de donnees |
| jinja2 | Templating HTML |
| rich | Affichage console formate |
| streamlit | Interface web (bonus) |
| pytest + pytest-cov | Tests unitaires |

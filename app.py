import streamlit as st
import yaml
import json
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from parser.arch_parser import ArchitectureParser
from analyzer.llm_analyzer import LLMAnalyzer
from mapper.cve_mapper import CVEMapper
from scenarios.attack_gen import AttackScenarioGenerator
from mitigations.mitigation_gen import MitigationGenerator
from intelligence.threat_intel import ThreatIntelEnricher
from output.report_builder import ReportBuilder

st.set_page_config(
    page_title="VulnAI - Vulnerability Management",
    page_icon="🔒",
    layout="wide",
)

# ── Styles ────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
  .critical { background:#e74c3c; color:white; padding:2px 8px; border-radius:4px; font-weight:bold; }
  .high     { background:#e67e22; color:white; padding:2px 8px; border-radius:4px; }
  .medium   { background:#f39c12; color:white; padding:2px 8px; border-radius:4px; }
  .low      { background:#27ae60; color:white; padding:2px 8px; border-radius:4px; }
  .kev-badge { background:#c0392b; color:white; padding:2px 6px; border-radius:10px; font-size:0.8em; }
</style>
""", unsafe_allow_html=True)


def load_config():
    with open("config.yaml") as f:
        return yaml.safe_load(f)


def severity_badge(sev):
    colors = {"CRITICAL": "#e74c3c", "HIGH": "#e67e22", "MEDIUM": "#f39c12", "LOW": "#27ae60"}
    c = colors.get(sev, "#999")
    return f'<span style="background:{c};color:white;padding:2px 8px;border-radius:4px;font-weight:bold">{sev}</span>'


# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.title("🔒 VulnAI")
    st.caption("Système de Gestion de Vulnérabilités piloté par l'IA")
    st.divider()
    st.markdown("**Modèle LLM**")
    try:
        config = load_config()
        st.info(f"{config['llm']['provider']} / {config['llm']['model']}")
    except Exception:
        st.error("config.yaml introuvable")
    st.divider()
    st.markdown("**Sources de Threat Intel**")
    st.markdown("- EPSS (FIRST.org)")
    st.markdown("- CISA KEV Catalog")
    st.markdown("- NVD / NIST")

# ── Titre ─────────────────────────────────────────────────────────────────────
st.title("🔒 VulnAI — Analyse de Vulnérabilités par IA")
st.markdown("Entrez la description textuelle de votre architecture pour lancer l'analyse automatique.")

# ── Entrée architecture ───────────────────────────────────────────────────────
col1, col2 = st.columns([3, 1])
with col1:
    default_arch = ""
    try:
        with open("data/mediconnect_architecture.txt", encoding="utf-8") as f:
            default_arch = f.read()
    except Exception:
        pass
    architecture_input = st.text_area(
        "Description de l'architecture",
        value=default_arch,
        height=250,
        placeholder="Décrivez votre architecture (composants, versions, exposition réseau...)",
    )

with col2:
    uploaded = st.file_uploader("Ou charger un fichier .txt", type=["txt"])
    if uploaded:
        architecture_input = uploaded.read().decode("utf-8")
    st.divider()
    run_btn = st.button("Lancer l'analyse", type="primary", use_container_width=True)

# ── Pipeline ──────────────────────────────────────────────────────────────────
if run_btn and architecture_input.strip():
    config = load_config()
    model = config["llm"]["model"]

    results = {}

    with st.status("Analyse en cours...", expanded=True) as status:

        st.write("Parsing de l'architecture...")
        parser = ArchitectureParser(model=model)
        architecture = parser.parse(architecture_input)
        st.write(f"  {len(architecture.components)} composants identifiés")

        st.write("Analyse LLM (peut prendre 1-2 min)...")
        analyzer = LLMAnalyzer(model=model, max_tokens=config["llm"]["max_tokens"])
        report = analyzer.analyze(architecture)
        vulns = report.get("vulnerabilities", [])
        st.write(f"  {len(vulns)} vulnérabilités détectées")

        st.write("Mapping CVE via NVD...")
        nvd_key = config["nvd"].get("api_key", "")
        mapper = CVEMapper(api_key=nvd_key or None, rate_limit_delay=config["nvd"]["rate_limit_delay"])
        vulns = mapper.enrich_report(vulns)

        st.write("Enrichissement EPSS + CISA KEV...")
        intel = ThreatIntelEnricher()
        vulns = intel.enrich(vulns)
        report["vulnerabilities"] = vulns
        report["threat_intel_meta"] = {"kev_catalog_size": intel.get_kev_count()}

        st.write("Génération des scénarios d'attaque...")
        scenario_gen = AttackScenarioGenerator(model=model)
        scenarios = scenario_gen.generate(vulns, architecture)
        report["attack_scenarios"] = [s.model_dump() for s in scenarios]

        st.write("Génération des mitigations...")
        mitigation_gen = MitigationGenerator(model=model)
        mitigations = mitigation_gen.generate(vulns)
        report["mitigations"] = [m.model_dump() for m in mitigations]

        builder = ReportBuilder(output_dir=config["output"]["report_dir"])
        builder.build_json(report, "mediconnect_report.json")
        builder.build_html(report, arch_name=architecture.name,
                           topology=architecture.network_topology,
                           filename="mediconnect_report.html")

        status.update(label="Analyse terminée !", state="complete")
        results = report
        results["_arch"] = architecture

    st.session_state["report"] = results

# ── Affichage des résultats ───────────────────────────────────────────────────
if "report" in st.session_state:
    report = st.session_state["report"]
    arch = report.get("_arch")
    vulns = report.get("vulnerabilities", [])
    kev_count = sum(1 for v in vulns if v.get("in_cisa_kev"))

    # Métriques
    st.divider()
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Score de risque", f"{report.get('risk_score', '?')}/100")
    m2.metric("Vulnérabilités", len(vulns))
    m3.metric("CRITICAL", sum(1 for v in vulns if v.get("severity") == "CRITICAL"))
    m4.metric("Dans CISA KEV", kev_count, help="CVEs activement exploitées dans la nature")
    m5.metric("Scénarios", len(report.get("attack_scenarios", [])))

    tab1, tab2, tab3, tab4 = st.tabs(["Vulnérabilités", "Threat Intel", "Scénarios d'attaque", "Mitigations"])

    # ── Tab 1 : Vulnérabilités ────────────────────────────────────────────────
    with tab1:
        st.subheader(f"Synthèse exécutive")
        st.info(report.get("summary", ""))
        st.markdown(f"**Justification du score :** {report.get('risk_justification', '')}")
        st.divider()
        for v in vulns:
            sev = v.get("severity", "")
            kev = " 🚨 CISA KEV" if v.get("in_cisa_kev") else ""
            with st.expander(f"{v.get('id')} — {v.get('component')} | {sev}{kev}"):
                c1, c2, c3 = st.columns(3)
                c1.markdown(f"**Type :** {v.get('type')}")
                c2.markdown(f"**CVSS :** {v.get('cvss_score')}")
                c3.markdown(f"**CVE :** {v.get('cve_hint') or v.get('cwe_id') or '—'}")
                st.markdown(f"**Description :** {v.get('description')}")
                st.markdown(f"**Vecteur d'attaque :** {v.get('attack_vector')}")
                st.markdown(f"**MITRE :** `{v.get('mitre_technique', '—')}`")

    # ── Tab 2 : Threat Intel ──────────────────────────────────────────────────
    with tab2:
        st.subheader("EPSS + CISA KEV")
        st.caption(f"Catalogue CISA KEV : {report.get('threat_intel_meta', {}).get('kev_catalog_size', '?')} entrées")
        st.divider()
        for v in vulns:
            cve = v.get("cve_hint", "")
            if not cve or not cve.startswith("CVE-"):
                continue
            epss = v.get("epss_score")
            percentile = v.get("epss_percentile")
            in_kev = v.get("in_cisa_kev", False)
            priority = v.get("threat_priority", 0)

            col1, col2, col3, col4 = st.columns([2, 2, 2, 1])
            col1.markdown(f"**{cve}**  \n{v.get('component', '')}")
            if epss is not None:
                col2.metric("EPSS", f"{epss:.1%}", help="Probabilité d'exploitation dans les 30 jours")
                col3.metric("Percentile", f"{percentile:.0%}")
            else:
                col2.markdown("EPSS : N/A")
                col3.markdown("")
            if in_kev:
                col4.markdown("🚨 **KEV**")
            else:
                col4.markdown("✅ Non KEV")
            st.progress(min(priority, 1.0), text=f"Priorité combinée : {priority:.2f}")
            st.divider()

    # ── Tab 3 : Scénarios ─────────────────────────────────────────────────────
    with tab3:
        scenarios = report.get("attack_scenarios", [])
        if not scenarios:
            st.warning("Aucun scénario généré.")
        for i, s in enumerate(scenarios):
            letter = chr(65 + i)
            with st.expander(f"Scénario {letter} — {s.get('title', '')}"):
                c1, c2 = st.columns(2)
                c1.markdown(f"**Objectif :** {s.get('objective')}")
                c2.markdown(f"**Acteur :** {s.get('threat_actor')}")
                st.markdown(f"**Impact :** {s.get('impact')}")
                st.markdown(f"**CVEs utilisées :** {', '.join(s.get('cves_used', [])) or 'N/A'}")
                st.divider()
                st.markdown("**Kill Chain MITRE ATT&CK :**")
                for step in s.get("kill_chain_steps", []):
                    st.markdown(f"- **{step.get('phase')}** `{step.get('technique_id')}` — {step.get('description')}")
                    if step.get("tools"):
                        st.caption(f"Outils : {', '.join(step['tools'])}")

    # ── Tab 4 : Mitigations ───────────────────────────────────────────────────
    with tab4:
        mitigations = report.get("mitigations", [])
        if not mitigations:
            st.warning("Aucune mitigation générée.")
        for m in mitigations:
            priority = m.get("priority", "")
            color = {"IMMEDIATE": "🔴", "SHORT_TERM": "🟠", "LONG_TERM": "🟢"}.get(priority, "⚪")
            with st.expander(f"{color} [{priority}] {m.get('title', '')}"):
                st.markdown(f"**Vulnérabilité :** {m.get('vulnerability_id')} | **Type :** {m.get('type')} | **Effort :** {m.get('effort')}")
                st.markdown(f"**Description :** {m.get('description')}")
                if m.get("implementation_steps"):
                    st.markdown("**Étapes :**")
                    for step in m["implementation_steps"]:
                        st.markdown(f"  {step}")
                if m.get("verification"):
                    st.code(m["verification"], language="bash")

elif not run_btn:
    st.info("Entrez une description d'architecture et cliquez sur **Lancer l'analyse**.")

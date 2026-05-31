import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from parser.arch_parser import ArchitectureParser
from analyzer.llm_analyzer import LLMAnalyzer
from mapper.cve_mapper import CVEMapper
from scenarios.attack_gen import AttackScenarioGenerator
from mitigations.mitigation_gen import MitigationGenerator
from intelligence.threat_intel import ThreatIntelEnricher
from output.report_builder import ReportBuilder

console = Console()


def load_config(path: str = "config.yaml") -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def main():
    config = load_config()
    console.print(Panel("[bold green]VulnAI - Systeme de Gestion de Vulnerabilites[/bold green]"))
    console.print(f"[cyan]LLM :[/cyan] {config['llm']['provider']} / {config['llm']['model']}")

    model = config["llm"]["model"]

    # ── Etape 1 : Parsing ─────────────────────────────────────────────────────
    console.print("\n[bold cyan]Etape 1/5 - Parsing de l'architecture...[/bold cyan]")
    with open("data/mediconnect_architecture.txt", encoding="utf-8") as f:
        description = f.read()

    parser = ArchitectureParser(model=model)
    architecture = parser.parse(description)
    console.print(f"  OK {len(architecture.components)} composants identifies dans '{architecture.name}'")

    table = Table(title="Composants detectes", show_lines=True)
    table.add_column("Nom", style="cyan")
    table.add_column("Type")
    table.add_column("Version")
    table.add_column("Exposition")
    for c in architecture.components:
        table.add_row(c.name, c.type, c.version or "-", c.exposure)
    console.print(table)

    # ── Etape 2 : Analyse LLM ────────────────────────────────────────────────
    console.print("\n[bold cyan]Etape 2/5 - Analyse LLM (1-2 min)...[/bold cyan]")
    analyzer = LLMAnalyzer(model=model, max_tokens=config["llm"]["max_tokens"])
    report = analyzer.analyze(architecture)
    vulns = report.get("vulnerabilities", [])
    console.print(f"  OK {len(vulns)} vulnerabilites | Score de risque : [bold red]{report.get('risk_score')}/100[/bold red]")

    # ── Etape 3 : Mapping CVE ────────────────────────────────────────────────
    console.print("\n[bold cyan]Etape 3/5 - Mapping CVE via NVD API...[/bold cyan]")
    nvd_key = config["nvd"].get("api_key", "")
    mapper = CVEMapper(api_key=nvd_key if nvd_key else None,
                       rate_limit_delay=config["nvd"]["rate_limit_delay"])
    enriched_vulns = mapper.enrich_report(vulns)

    # Threat Intelligence : EPSS + CISA KEV
    console.print("  Enrichissement EPSS + CISA KEV...")
    intel = ThreatIntelEnricher()
    enriched_vulns = intel.enrich(enriched_vulns)
    report["vulnerabilities"] = enriched_vulns
    report["threat_intel_meta"] = {"kev_catalog_size": intel.get_kev_count()}
    kev_count = sum(1 for v in enriched_vulns if v.get("in_cisa_kev"))
    console.print(f"  OK CVE enrichies | {kev_count} dans CISA KEV | catalogue: {intel.get_kev_count()} entrees")

    # ── Etape 4 : Scenarios d'attaque ─────────────────────────────────────────
    console.print("\n[bold cyan]Etape 4/5 - Generation des scenarios d'attaque...[/bold cyan]")
    scenario_gen = AttackScenarioGenerator(model=model)
    scenarios = scenario_gen.generate(vulns, architecture)
    report["attack_scenarios"] = [s.model_dump() for s in scenarios]
    console.print(f"  OK {len(scenarios)} scenarios generes")

    # ── Etape 5 : Mitigations ────────────────────────────────────────────────
    console.print("\n[bold cyan]Etape 5/5 - Generation des mitigations...[/bold cyan]")
    mitigation_gen = MitigationGenerator(model=model)
    mitigations = mitigation_gen.generate(vulns)
    report["mitigations"] = [m.model_dump() for m in mitigations]
    console.print(f"  OK {len(mitigations)} mitigations generees")

    # ── Rapport ───────────────────────────────────────────────────────────────
    builder = ReportBuilder(output_dir=config["output"]["report_dir"])
    json_path = builder.build_json(report, "mediconnect_report.json")
    html_path = builder.build_html(
        report,
        arch_name=architecture.name,
        topology=architecture.network_topology,
        filename="mediconnect_report.html",
    )

    console.print(f"\n  JSON : {json_path}")
    console.print(f"  HTML : {html_path}")
    console.print("\n[bold green]Pipeline termine.[/bold green]")


if __name__ == "__main__":
    main()

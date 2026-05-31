"""
Étape 2.2 — Construction de la base CVE enrichie pour MediConnect Corp.
Interroge l'API NVD pour chaque composant prioritaire du TP.
"""
from mapper.cve_mapper import CVEMapper
from rich.console import Console
from rich.table import Table

console = Console()

# Composants prioritaires définis dans le TP (tableau page 9-10)
PRIORITY_COMPONENTS = [
    {"component": "Mirth Connect",  "version": "4.4.0", "keyword": "mirth connect RCE",              "expected_cve": "CVE-2023-43208"},
    {"component": "PHP / Laravel",  "version": "7.4/8.x","keyword": "PHP 7.4 deserialization",        "expected_cve": "CVE-2021-21236"},
    {"component": "MySQL",          "version": "5.7",   "keyword": "MySQL 5.7 privilege escalation",  "expected_cve": "CVE-2021-2154"},
    {"component": "wkhtmltopdf",    "version": "0.12.5","keyword": "wkhtmltopdf SSRF",                "expected_cve": "CVE-2022-35583"},
    {"component": "Redis",          "version": "6.0",   "keyword": "Redis unauthenticated RCE",       "expected_cve": "CVE-2022-0543"},
    {"component": "Nginx",          "version": "1.18",  "keyword": "nginx 1.18 vulnerability",        "expected_cve": "CVE-2021-23017"},
]


def build_cve_database(api_key: str = "") -> list:
    mapper = CVEMapper(api_key=api_key if api_key else None)
    results = []

    console.print("\n[bold cyan]Construction de la base CVE enrichie...[/bold cyan]")

    for item in PRIORITY_COMPONENTS:
        console.print(f"  Recherche : [cyan]{item['component']} {item['version']}[/cyan]")

        # Vérification du CVE attendu en premier
        expected = mapper.get_cve_details(item["expected_cve"])
        if expected:
            entry = {**item, "cve_found": expected}
            console.print(f"    [green]OK[/green] {item['expected_cve']} - CVSS {expected.get('cvss_score')}")
        else:
            # Fallback recherche par mot-clé
            cves = mapper.search_by_keyword(item["keyword"], limit=3)
            entry = {**item, "cve_found": cves[0] if cves else None}
            if cves:
                console.print(f"    [yellow]~[/yellow] CVE attendu non trouve, alternative : {cves[0]['cve_id']}")
            else:
                console.print(f"    [red]X[/red] Aucun CVE trouve (application fallback CWE)")

        results.append(entry)

    return results


def display_cve_table(results: list):
    table = Table(title="Base CVE Enrichie — MediConnect Corp", show_lines=True)
    table.add_column("Composant", style="cyan")
    table.add_column("Version")
    table.add_column("CVE")
    table.add_column("CVSS")
    table.add_column("Vecteur")
    table.add_column("Statut")

    for item in results:
        cve = item.get("cve_found")
        if cve:
            score = cve.get("cvss_score", "?")
            vector = cve.get("cvss_vector", "")[:35] or "—"
            color = "red" if float(score or 0) >= 9 else "orange3" if float(score or 0) >= 7 else "yellow"
            table.add_row(
                item["component"],
                item["version"],
                cve.get("cve_id", "—"),
                f"[{color}]{score}[/{color}]",
                vector,
                cve.get("status", "—"),
            )
        else:
            table.add_row(item["component"], item["version"], "[red]Non trouvé[/red]", "—", "—", "—")

    console.print(table)


if __name__ == "__main__":
    results = build_cve_database()
    display_cve_table(results)

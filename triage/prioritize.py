#!/usr/bin/env python3
"""Compare les constats Trivy initiaux au jeu enrichi de PayFlow."""

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}
SEVERITY_SCORES = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 1, "UNKNOWN": 2}
EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNASSESSED": 1,
    "UNREACHABLE": 0,
}
PRIORITIES = (
    (18, "P0", "< 24 h", "Remédier immédiatement"),
    (12, "P1", "7 j", "Corriger cette semaine"),
    (6, "P2", "30 j", "Planifier la correction"),
    (2, "P3", "90 j", "Surveiller et corriger"),
    (0, "P4", "Clôturé / inatteignable", "Documenter le classement"),
)
BASE_DIR = Path(__file__).resolve().parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def read_json(path: Path) -> Any:
    with path.open(encoding="utf-8-sig") as source:
        return json.load(source)


def load_mock_vulnerabilities(path: Path) -> list[dict[str, Any]]:
    return read_json(path)


def cvss_score(value: Any) -> float | None:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return score if 0 <= score <= 10 else None


def trivy_cvss(finding: dict[str, Any]) -> float | None:
    sources = finding.get("CVSS", {})
    preferred = [finding.get("SeveritySource"), "nvd", *sorted(sources)]
    for version in ("V3Score", "V4Score", "V2Score"):
        for source in preferred:
            score = cvss_score(sources.get(source, {}).get(version))
            if score is not None:
                return score
    return None


def severity_from_cvss(score: float | None, fallback: str = "UNKNOWN") -> str:
    if score is None:
        return fallback
    for threshold, severity in ((9, "CRITICAL"), (7, "HIGH"), (4, "MEDIUM")):
        if score >= threshold:
            return severity
    return "LOW"


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> list[dict[str, Any]]:
    def finding(identifier, package, version, severity, cvss, target):
        return {
            "cve_id": identifier,
            "package": package,
            "installed_version": version,
            "asset_name": default_asset,
            "asset_context": default_context,
            "severity": severity,
            "cvss_score": cvss,
            "exploitability": "UNASSESSED",
            "target": target,
        }

    if trivy_json_path.is_file():
        source = read_json(trivy_json_path)
        if not isinstance(source, dict) or not {"Results", "SchemaVersion"} & source.keys():
            raise ValueError(f"Export Trivy JSON invalide : {trivy_json_path}")
        return [
            finding(
                vuln["VulnerabilityID"], vuln.get("PkgName"), vuln.get("InstalledVersion"),
                vuln.get("Severity", "UNKNOWN").upper(), trivy_cvss(vuln), result.get("Target"),
            )
            for result in source.get("Results", [])
            for vuln in result.get("Vulnerabilities", [])
        ]

    if trivy_sarif_path.is_file():
        source = read_json(trivy_sarif_path)
        if not isinstance(source, dict) or "runs" not in source:
            raise ValueError(f"Export Trivy SARIF invalide : {trivy_sarif_path}")
        findings = []
        fallback = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}
        for run in source["runs"]:
            rules = {rule["id"]: rule for rule in run["tool"]["driver"].get("rules", [])}
            for result in run.get("results", []):
                identifier = result.get("ruleId", result.get("rule", {}).get("id"))
                if not identifier:
                    continue
                props = {**rules.get(identifier, {}).get("properties", {}), **result.get("properties", {})}
                cvss = cvss_score(props.get("security-severity"))
                level = result.get("level", rules.get(identifier, {}).get("defaultConfiguration", {}).get("level"))
                severity = severity_from_cvss(cvss, fallback.get(level, "UNKNOWN"))
                locations = result.get("locations") or [{}]
                target = locations[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
                findings.append(finding(identifier, props.get("packageName"), props.get("installedVersion"),
                                        severity, cvss, target))
        return findings

    raise FileNotFoundError(f"Export Trivy initial absent : {trivy_json_path} ou {trivy_sarif_path}")


def evaluate_vulnerability(vuln: dict[str, Any]) -> dict[str, Any]:
    ctx_score = ASSET_CONTEXT_SCORES[vuln["asset_context"]]
    sev_score = SEVERITY_SCORES[vuln["severity"]]
    exp_score = EXPLOITABILITY_SCORES[vuln["exploitability"]]
    score = ctx_score * sev_score * exp_score
    for threshold, priority, sla, action in PRIORITIES:
        if score >= threshold:
            return {
                **vuln, "ctx_score": ctx_score, "sev_score": sev_score, "exp_score": exp_score,
                "score": score, "priority": priority, "sla": sla, "action": action,
            }
    raise ValueError(f"Score négatif : {score}")


def markdown_cell(value: Any) -> str:
    return str(value if value is not None else "—").replace("|", r"\|").replace("\n", " ")


def ranking_rows(results: list[dict[str, Any]]) -> list[str]:
    rows = [
        "| Priorité | SLA | Identifiant | Paquet | Version | Actif / cible | Sévérité | CVSS | Exploitabilité | Score |",
        "| --- | --- | --- | --- | --- | --- | --- | ---: | --- | ---: |",
    ]
    for row in results:
        target = row.get("target") or row["asset_name"]
        scores = f'{row["ctx_score"]} × {row["sev_score"]} × {row["exp_score"]} = {row["score"]}'
        values = (row["priority"], row["sla"], row["cve_id"], row.get("package"),
                  row.get("installed_version"), target, row["severity"], row.get("cvss_score"),
                  row["exploitability"], scores)
        rows.append("| " + " | ".join(map(markdown_cell, values)) + " |")
    if not results:
        rows.extend(("", "Aucun constat dans cet export."))
    return rows


def generate_markdown_report(
    mock_results: list[dict[str, Any]],
    trivy_results: list[dict[str, Any]],
    output_path: Path,
) -> None:
    mock_counts = Counter(row["priority"] for row in mock_results)
    trivy_counts = Counter(row["priority"] for row in trivy_results)
    lines = [
        "# PayFlow — Priorisation P0 à P4",
        "",
        "Score = contexte d’actif × sévérité × exploitabilité.",
        "",
        "| Priorité | SLA | Mock enrichi | Trivy initial |",
        "| --- | --- | ---: | ---: |",
        *[f"| {p} | {sla} | {mock_counts[p]} | {trivy_counts[p]} |" for _, p, sla, _ in PRIORITIES],
        "",
        "## Du constat à la priorité",
        "",
        "| Métadonnée | Mock | Trivy initial | Traitement |",
        "| --- | --- | --- | --- |",
        "| Contexte d’actif | Exposition renseignée | Exposition absente | PayFlow supposé critique et exposé (3) |",
        "| Exploitation CISA KEV / PoC | Renseignée selon le cas | Aucune validation indépendante | Exploitabilité à qualifier, facteur provisoire de 1 |",
        "| Atteignabilité | Renseignée selon le cas | Graphe d’appels absent | Confirmer sur le code et les usages avant tout passage à P4 |",
        "| CVSS | Score renseigné | Facultatif et variable selon la source | Conserver le score disponible et la sévérité scanner |",
        "",
        "Une alerte inatteignable du mock prend un facteur de 0, même si son CVSS atteint 10. Les priorités Trivy restent provisoires tant que le contexte et l’exploitabilité sont à confirmer.",
        "",
        "## Classement du mock enrichi",
        "",
        *ranking_rows(mock_results),
        "",
        "## Classement du scan Trivy initial",
        "",
        *ranking_rows(trivy_results),
        "",
    ]
    output_path.write_text("\n".join(lines), encoding="utf-8")


def rank(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    evaluated = (evaluate_vulnerability(finding) for finding in findings)
    return sorted(evaluated, key=lambda row: (-row["score"], -(row.get("cvss_score") or 0), row["cve_id"]))


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--mock", type=Path, default=MOCK_INPUT_FILE)
    cli.add_argument("--json", type=Path, default=TRIVY_JSON_FILE)
    cli.add_argument("--sarif", type=Path, default=TRIVY_SARIF_FILE)
    cli.add_argument("--output", type=Path, default=OUTPUT_REPORT)
    args = cli.parse_args()
    mock = rank(load_mock_vulnerabilities(args.mock))
    trivy = rank(parse_trivy_report(args.json, args.sarif))
    generate_markdown_report(mock, trivy, args.output)
    print(f"{len(mock)} alertes mock et {len(trivy)} alertes Trivy → {args.output}")


if __name__ == "__main__":
    main()

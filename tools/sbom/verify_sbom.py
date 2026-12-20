#!/usr/bin/env python3
"""Verify CycloneDX JSON SBOM completeness against an OpenEMS fat JAR or UI archive.

Composes ``sbom_scanner.py`` (reusable by Story 6 BSI TR-03183-2 enrichment).
Requires only the Python 3 standard library.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tarfile
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from sbom_scanner import (  # noqa: E402
    TAR_EXTENSIONS,
    VERSION_RE,
    EmbeddedJar,
    SbomComponent,
    classify_jar,
    extract_embedded_jars,
    find_inlined_packages,
    load_sbom,
    match_jars_to_sbom,
    parse_manifest,
    parse_pom_properties,
    parse_purl,
    scan_repo_metadata,
    scan_ui_tarball,
    versions_compatible,
)

__all__ = [
    "VERSION_RE",
    "EmbeddedJar",
    "SbomComponent",
    "VerificationReport",
    "classify_jar",
    "extract_embedded_jars",
    "find_inlined_packages",
    "format_markdown",
    "format_ui_markdown",
    "load_sbom",
    "main",
    "parse_manifest",
    "parse_pom_properties",
    "parse_purl",
    "verify_sbom",
    "verify_ui_tarball",
    "versions_compatible",
]


@dataclass
class VerificationReport:
    artifact: str
    sbom: str
    sbom_spec_version: str
    include_internal: bool
    total_embedded_jars: int
    total_external_jars: int
    total_wrapper_jars: int
    total_internal_jars: int
    total_sbom_components: int
    matched_external_jars: int
    matched_wrapper_jars: int
    matched_internal_jars: int
    missing_external: list[dict[str, Any]]
    missing_wrappers: list[dict[str, Any]]
    missing_internal: list[dict[str, Any]]
    inlined_third_party: list[dict[str, Any]]
    version_mismatches: list[dict[str, Any]]
    extra_sbom_components: list[dict[str, Any]]

    @property
    def has_discrepancies(self) -> bool:
        return bool(
            self.missing_external
            or self.missing_wrappers
            or self.inlined_third_party
            or self.version_mismatches
            or self.extra_sbom_components
            or (self.include_internal and self.missing_internal)
        )


def verify_sbom(
    artifact_path: Path,
    sbom_path: Path,
    include_internal: bool = False,
    repo_root: Path | None = None,
) -> VerificationReport:
    """Compare all embedded JARs in artifact_path against sbom_path."""
    embedded_jars = extract_embedded_jars(artifact_path)
    spec_version, sbom_components = load_sbom(sbom_path, artifact_path.name)
    matches = match_jars_to_sbom(embedded_jars, sbom_components)
    repo = scan_repo_metadata(repo_root) if repo_root is not None else None

    totals = {"external": 0, "wrapper": 0, "internal": 0}
    matched = {"external": 0, "wrapper": 0, "internal": 0}
    inlined_third_party: list[dict[str, Any]] = []
    version_mismatches: list[dict[str, Any]] = []

    for jar in embedded_jars:
        totals[jar.category] += 1
        if jar.category == "internal" and jar.inlined_packages:
            entry: dict[str, Any] = {
                "path": jar.path,
                "bundle_symbolic_name": jar.bsn,
                "packages": jar.inlined_packages,
                "class_count": jar.inlined_class_count,
            }
            if repo and jar.bsn and (libs := repo["internal_libs"].get(jar.bsn)):
                entry["vendored_libs"] = [lib["path"] for lib in libs]
            inlined_third_party.append(entry)

        if hits := matches.jar_matches.get(jar.path):
            matched[jar.category] += 1
            for comp, reason, expected in hits:
                if expected and comp.version and not versions_compatible(expected, comp.version):
                    version_mismatches.append({
                        "jar_path": jar.path,
                        "jar_category": jar.category,
                        "artifact_version": expected,
                        "sbom_component": comp.label,
                        "sbom_version": comp.version,
                        "match_reason": reason,
                    })
        elif jar.path in matches.fragment_covered:
            matched[jar.category] += 1

    missing: dict[str, list[dict[str, Any]]] = {"external": [], "wrapper": [], "internal": []}
    for jar in matches.unmatched_jars:
        item: dict[str, Any] = {
            "path": jar.path,
            "filename": jar.filename,
            "bundle_symbolic_name": jar.bsn,
            "fragment_host": jar.fragment_host,
            "version": jar.version,
            "maven_gavs": [f"{g}:{a}:{v}" for g, a, v in jar.maven_gavs],
            "sha1": jar.hashes["SHA-1"],
            "sha512": jar.hashes["SHA-512"],
        }
        if repo and jar.category == "wrapper" and jar.bsn and (w := repo["wrappers"].get(jar.bsn)):
            item["repo_upstream_purls"] = w["upstream_purls"]
            if w["license"]:
                item["repo_license"] = w["license"]
        missing[jar.category].append(item)

    extra_sbom = [
        {"component": c.label, "group": c.group, "name": c.name, "version": c.version, "file_paths": c.file_paths}
        for c in matches.unmatched_components
    ]

    return VerificationReport(
        artifact=str(artifact_path), sbom=str(sbom_path), sbom_spec_version=spec_version,
        include_internal=include_internal, total_embedded_jars=len(embedded_jars),
        total_external_jars=totals["external"], total_wrapper_jars=totals["wrapper"],
        total_internal_jars=totals["internal"], total_sbom_components=len(sbom_components),
        matched_external_jars=matched["external"], matched_wrapper_jars=matched["wrapper"],
        matched_internal_jars=matched["internal"], missing_external=missing["external"],
        missing_wrappers=missing["wrapper"], missing_internal=missing["internal"],
        inlined_third_party=inlined_third_party, version_mismatches=version_mismatches,
        extra_sbom_components=extra_sbom,
    )


def verify_ui_tarball(artifact_path: Path, sbom_path: Path) -> dict[str, Any]:
    """Compare packages in a UI archive's 3rdpartylicenses.txt against a CycloneDX UI SBOM."""
    spec_version, sbom_components = load_sbom(sbom_path, artifact_path.name)
    sbom_names = {f"{c.group}/{c.name}" if c.group else c.name for c in sbom_components}
    bundled_pkgs = list(scan_ui_tarball(artifact_path).keys())
    missing = [p for p in bundled_pkgs if p not in sbom_names]
    return {
        "artifact": str(artifact_path),
        "sbom": str(sbom_path),
        "sbom_spec_version": spec_version,
        "total_sbom_components": len(sbom_components),
        "total_bundled_packages": len(bundled_pkgs),
        "matched_bundled_packages": len(bundled_pkgs) - len(missing),
        "missing_bundled_packages": missing,
        "has_discrepancies": bool(missing),
    }


def pct(part: int, total: int) -> str:
    return "100.0%" if total == 0 else f"{(part / total) * 100:.1f}%"


def md_table(title: str, headers: list[str], rows: list[list[str]], align: list[str] | None = None) -> list[str]:
    if not rows:
        return []
    sep = align or ["---"] * len(headers)
    return ["", f"### {title}", "", "| " + " | ".join(headers) + " |", "| " + " | ".join(sep) + " |", *("| " + " | ".join(r) + " |" for r in rows)]


def format_markdown(r: VerificationReport) -> str:
    """Render a VerificationReport as a GitHub-flavored Markdown summary."""
    status = "FAIL (discrepancies found)" if r.has_discrepancies else "PASS (complete)"
    tp_t, tp_m = r.total_external_jars + r.total_wrapper_jars, r.matched_external_jars + r.matched_wrapper_jars
    tp_miss = len(r.missing_external) + len(r.missing_wrappers)
    all_m, all_miss = tp_m + r.matched_internal_jars, tp_miss + len(r.missing_internal)

    lines = [
        f"## SBOM Completeness Verification: `{os.path.basename(r.artifact)}`",
        "",
        f"- **Artifact:** `{r.artifact}`",
        f"- **SBOM:** `{os.path.basename(r.sbom)}` (CycloneDX `{r.sbom_spec_version}`, `{r.total_sbom_components}` components)",
        f"- **Internal bundles required:** `{'yes' if r.include_internal else 'no (third-party + wrappers only)'}`",
        f"- **Result:** **{status}**",
    ]
    lines += md_table(
        "Coverage Summary",
        ["Category", "Embedded in Artifact", "Matched in SBOM", "Missing", "Coverage"],
        [
            ["External third-party JARs", str(r.total_external_jars), str(r.matched_external_jars), str(len(r.missing_external)), pct(r.matched_external_jars, r.total_external_jars)],
            ["OpenEMS wrapper bundles (`io.openems.wrapper.*`)", str(r.total_wrapper_jars), str(r.matched_wrapper_jars), str(len(r.missing_wrappers)), pct(r.matched_wrapper_jars, r.total_wrapper_jars)],
            ["**All third-party (External + Wrappers)**", f"**{tp_t}**", f"**{tp_m}**", f"**{tp_miss}**", f"**{pct(tp_m, tp_t)}**"],
            ["Internal OpenEMS bundles (`io.openems.*`)", str(r.total_internal_jars), str(r.matched_internal_jars), str(len(r.missing_internal)), pct(r.matched_internal_jars, r.total_internal_jars)],
            ["**Total embedded JARs**", f"**{r.total_embedded_jars}**", f"**{all_m}**", f"**{all_miss}**", f"**{pct(all_m, r.total_embedded_jars)}**"],
        ],
        ["---", "---:", "---:", "---:", "---:"],
    )
    lines += [
        "", "### Discrepancy Counts", "",
        f"- Missing external third-party JARs: **{len(r.missing_external)}**",
        f"- Missing wrapper bundles: **{len(r.missing_wrappers)}**",
        f"- Internal bundles with inlined third-party packages: **{len(r.inlined_third_party)}**",
        f"- Version mismatches: **{len(r.version_mismatches)}**",
        f"- Extra / unmatched SBOM components: **{len(r.extra_sbom_components)}**",
        f"- Missing internal OpenEMS bundles ({'checked' if r.include_internal else 'informational'}): **{len(r.missing_internal)}**",
    ]

    def missing_rows(items: list[dict[str, Any]], with_purls: bool = False) -> list[list[str]]:
        return [
            [
                f"`{i['path']}`",
                f"`{i['bundle_symbolic_name']}`" if i["bundle_symbolic_name"] else "—",
                f"`{i['version']}`",
                ", ".join(f"`{g}`" for g in i["maven_gavs"]) or "—",
                *([", ".join(f"`{p}`" for p in i.get("repo_upstream_purls", [])) or "—"] if with_purls else []),
            ]
            for i in items
        ]

    lines += md_table("Missing External Third-Party JARs", ["Embedded Path", "Bundle-SymbolicName", "Version", "Maven GAVs"], missing_rows(r.missing_external))
    has_purls = any("repo_upstream_purls" in i for i in r.missing_wrappers)
    w_hdr = ["Embedded Path", "Bundle-SymbolicName", "Version", "Embedded Maven GAVs", *(["Resolved Upstream PURLs (Repo)"] if has_purls else [])]
    lines += md_table("Missing OpenEMS Wrapper Bundles", w_hdr, missing_rows(r.missing_wrappers, with_purls=has_purls))

    has_vlibs = any("vendored_libs" in i for i in r.inlined_third_party)
    i_hdr = ["Embedded Path", "Bundle-SymbolicName", "Inlined Packages", "Class Files", *(["Vendored Libs (Repo)"] if has_vlibs else [])]
    i_rows = [
        [
            f"`{i['path']}`",
            f"`{i['bundle_symbolic_name']}`" if i["bundle_symbolic_name"] else "—",
            ", ".join(f"`{p}`" for p in i["packages"]),
            str(i["class_count"]),
            *([", ".join(f"`{v}`" for v in i.get("vendored_libs", [])) or "—"] if has_vlibs else []),
        ]
        for i in r.inlined_third_party
    ]
    lines += md_table("Internal Bundles with Inlined Third-Party Packages", i_hdr, i_rows)
    lines += md_table("Version Mismatches", ["Embedded Path", "Artifact Version", "SBOM Component", "SBOM Version", "Match Strategy"], [[f"`{m['jar_path']}`", f"`{m['artifact_version']}`", f"`{m['sbom_component']}`", f"`{m['sbom_version']}`", f"`{m['match_reason']}`"] for m in r.version_mismatches])
    lines += md_table("Extra / Unmatched SBOM Components", ["SBOM Component", "Version", "Reported File Paths"], [[f"`{c['component']}`", f"`{c['version']}`", ", ".join(f"`{p}`" for p in c["file_paths"]) or "—"] for c in r.extra_sbom_components])
    if r.include_internal:
        lines += md_table(f"Missing Internal OpenEMS Bundles ({len(r.missing_internal)})", ["Embedded Path", "Bundle-SymbolicName", "Version"], [[f"`{i['path']}`", f"`{i['bundle_symbolic_name']}`" if i["bundle_symbolic_name"] else "—", f"`{i['version']}`"] for i in r.missing_internal])
    return "\n".join(lines) + "\n"


def format_ui_markdown(r: dict[str, Any]) -> str:
    status = "FAIL (discrepancies found)" if r["has_discrepancies"] else "PASS (complete)"
    lines = [
        f"## SBOM Completeness Verification: `{os.path.basename(r['artifact'])}`",
        "",
        f"- **Artifact:** `{r['artifact']}` (via `3rdpartylicenses.txt`)",
        f"- **SBOM:** `{os.path.basename(r['sbom'])}` (CycloneDX `{r['sbom_spec_version']}`, `{r['total_sbom_components']}` components)",
        f"- **Bundled packages matched:** `{r['matched_bundled_packages']} / {r['total_bundled_packages']}` ({pct(r['matched_bundled_packages'], r['total_bundled_packages'])})",
        f"- **Result:** **{status}**",
    ]
    lines += md_table("Missing Bundled UI Packages", ["Package"], [[f"`{p}`"] for p in r["missing_bundled_packages"]])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify CycloneDX JSON SBOM completeness against an OpenEMS JAR or UI tar archive.")
    parser.add_argument("--artifact", required=True, type=Path, help="Path to built fat JAR or UI .tar.xz archive.")
    parser.add_argument("--sbom", required=True, type=Path, help="Path to CycloneDX JSON SBOM.")
    parser.add_argument("--repo-root", type=Path, help="Optional OpenEMS repo root to resolve missing wrapper PURLs and vendored libs.")
    parser.add_argument("--include-internal", action="store_true", help="Also fail on missing io.openems.* bundles (JARs only).")
    parser.add_argument("--markdown-output", type=Path, help="Optional Markdown report output path.")
    parser.add_argument("--json-output", type=Path, help="Optional JSON report output path.")
    parser.add_argument("--no-fail", action="store_true", help="Exit 0 even when discrepancies are found.")
    args = parser.parse_args(argv)

    for label, path in (("artifact", args.artifact), ("SBOM file", args.sbom)):
        if not path.is_file():
            print(f"Error: {label} not found: {path}", file=sys.stderr)
            return 2
    if args.repo_root is not None and not args.repo_root.is_dir():
        print(f"Error: repo root not found: {args.repo_root}", file=sys.stderr)
        return 2

    try:
        if any(args.artifact.name.endswith(ext) for ext in TAR_EXTENSIONS):
            ui_report = verify_ui_tarball(args.artifact, args.sbom)
            markdown, payload, has_discrepancies = format_ui_markdown(ui_report), ui_report, ui_report["has_discrepancies"]
        else:
            report = verify_sbom(args.artifact, args.sbom, include_internal=args.include_internal, repo_root=args.repo_root)
            markdown, payload, has_discrepancies = format_markdown(report), asdict(report), report.has_discrepancies
    except (zipfile.BadZipFile, tarfile.TarError, json.JSONDecodeError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(markdown)
    if args.markdown_output:
        args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_output.write_text(markdown, encoding="utf-8")
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return 1 if (has_discrepancies and not args.no_fail) else 0


if __name__ == "__main__":
    sys.exit(main())

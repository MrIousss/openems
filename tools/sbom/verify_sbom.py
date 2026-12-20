#!/usr/bin/env python3
"""Verify CycloneDX JSON SBOM completeness against an OpenEMS fat JAR or UI archive.

Composes three cleanly separated modules (see ``ARCHITECTURE.md`` §4):
  - ``sbom_common.py`` — shared CycloneDX loading, hashing, PURL & version helpers
  - ``jar_scanner.py`` — Java/OSGi fat JAR & repo scanning + JAR <-> SBOM matching
  - ``ui_scanner.py``  — Angular/npm UI tarball & lockfile verification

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

# Ensure sibling modules are importable regardless of the caller's working directory.
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from jar_scanner import (  # noqa: E402
    VERSION_RE,
    EmbeddedJar,
    classify_jar,
    extract_embedded_jars,
    find_inlined_packages,
    match_jars_to_sbom,
    parse_manifest,
    parse_pom_properties,
    scan_java_repo_metadata,
)
from sbom_common import (  # noqa: E402
    SbomComponent,
    load_sbom,
    parse_purl,
    versions_compatible,
)
from ui_scanner import is_tar_artifact, verify_ui_tarball  # noqa: E402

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
    """Structured completeness report for an OpenEMS fat JAR vs. its CycloneDX SBOM."""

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
        """Return True if any required completeness or version check failed."""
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
    """Compare all embedded JARs in ``artifact_path`` against ``sbom_path``.

    When ``repo_root`` is provided, missing wrappers are annotated with their
    upstream Maven PURLs from ``io.openems.wrapper/*.bnd`` and inlined internal
    bundles are annotated with their vendored ``@lib/*.jar`` paths.
    """
    embedded_jars = extract_embedded_jars(artifact_path)
    spec_version, sbom_components = load_sbom(sbom_path, artifact_path.name)
    matches = match_jars_to_sbom(embedded_jars, sbom_components)
    java_repo = scan_java_repo_metadata(repo_root) if repo_root is not None else None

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
            if java_repo and jar.bsn:
                vendored = java_repo["internal_libs"].get(jar.bsn)
                if vendored:
                    entry["vendored_libs"] = [lib["path"] for lib in vendored]
            inlined_third_party.append(entry)

        hits = matches.jar_matches.get(jar.path)
        if hits:
            matched[jar.category] += 1
            for comp, reason, expected_version in hits:
                if expected_version and comp.version and not versions_compatible(expected_version, comp.version):
                    version_mismatches.append({
                        "jar_path": jar.path,
                        "jar_category": jar.category,
                        "artifact_version": expected_version,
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
        if java_repo and jar.category == "wrapper" and jar.bsn:
            wrapper_meta = java_repo["wrappers"].get(jar.bsn)
            if wrapper_meta:
                item["repo_upstream_purls"] = wrapper_meta["upstream_purls"]
                if wrapper_meta["license"]:
                    item["repo_license"] = wrapper_meta["license"]
        missing[jar.category].append(item)

    extra_sbom = [
        {
            "component": comp.label,
            "group": comp.group,
            "name": comp.name,
            "version": comp.version,
            "file_paths": comp.file_paths,
        }
        for comp in matches.unmatched_components
    ]

    return VerificationReport(
        artifact=str(artifact_path),
        sbom=str(sbom_path),
        sbom_spec_version=spec_version,
        include_internal=include_internal,
        total_embedded_jars=len(embedded_jars),
        total_external_jars=totals["external"],
        total_wrapper_jars=totals["wrapper"],
        total_internal_jars=totals["internal"],
        total_sbom_components=len(sbom_components),
        matched_external_jars=matched["external"],
        matched_wrapper_jars=matched["wrapper"],
        matched_internal_jars=matched["internal"],
        missing_external=missing["external"],
        missing_wrappers=missing["wrapper"],
        missing_internal=missing["internal"],
        inlined_third_party=inlined_third_party,
        version_mismatches=version_mismatches,
        extra_sbom_components=extra_sbom,
    )


# ---------------------------------------------------------------------------
# Markdown report formatting
# ---------------------------------------------------------------------------


def pct(part: int, total: int) -> str:
    """Format ``part / total`` as a percentage string (``100.0%`` when total is 0)."""
    if total == 0:
        return "100.0%"
    return f"{(part / total) * 100:.1f}%"


def md_table(
    title: str,
    headers: list[str],
    rows: list[list[str]],
    align: list[str] | None = None,
) -> list[str]:
    """Render a titled Markdown table, returning an empty list when ``rows`` is empty."""
    if not rows:
        return []
    separators = align or ["---"] * len(headers)
    lines = [
        "",
        f"### {title}",
        "",
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(separators) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return lines


def _format_missing_rows(items: list[dict[str, Any]], include_repo_purls: bool = False) -> list[list[str]]:
    """Build Markdown table rows for missing external or wrapper JARs."""
    rows: list[list[str]] = []
    for item in items:
        row = [
            f"`{item['path']}`",
            f"`{item['bundle_symbolic_name']}`" if item["bundle_symbolic_name"] else "—",
            f"`{item['version']}`",
            ", ".join(f"`{gav}`" for gav in item["maven_gavs"]) or "—",
        ]
        if include_repo_purls:
            purls = ", ".join(f"`{purl}`" for purl in item.get("repo_upstream_purls", []))
            row.append(purls or "—")
        rows.append(row)
    return rows


def format_markdown(report: VerificationReport) -> str:
    """Render a ``VerificationReport`` as GitHub-flavored Markdown."""
    status = "FAIL (discrepancies found)" if report.has_discrepancies else "PASS (complete)"
    tp_total = report.total_external_jars + report.total_wrapper_jars
    tp_matched = report.matched_external_jars + report.matched_wrapper_jars
    tp_missing = len(report.missing_external) + len(report.missing_wrappers)
    all_matched = tp_matched + report.matched_internal_jars
    all_missing = tp_missing + len(report.missing_internal)

    lines = [
        f"## SBOM Completeness Verification: `{os.path.basename(report.artifact)}`",
        "",
        f"- **Artifact:** `{report.artifact}`",
        f"- **SBOM:** `{os.path.basename(report.sbom)}` (CycloneDX `{report.sbom_spec_version}`, `{report.total_sbom_components}` components)",
        f"- **Internal bundles required:** `{'yes' if report.include_internal else 'no (third-party + wrappers only)'}`",
        f"- **Result:** **{status}**",
    ]

    coverage_rows = [
        [
            "External third-party JARs",
            str(report.total_external_jars),
            str(report.matched_external_jars),
            str(len(report.missing_external)),
            pct(report.matched_external_jars, report.total_external_jars),
        ],
        [
            "OpenEMS wrapper bundles (`io.openems.wrapper.*`)",
            str(report.total_wrapper_jars),
            str(report.matched_wrapper_jars),
            str(len(report.missing_wrappers)),
            pct(report.matched_wrapper_jars, report.total_wrapper_jars),
        ],
        [
            "**All third-party (External + Wrappers)**",
            f"**{tp_total}**",
            f"**{tp_matched}**",
            f"**{tp_missing}**",
            f"**{pct(tp_matched, tp_total)}**",
        ],
        [
            "Internal OpenEMS bundles (`io.openems.*`)",
            str(report.total_internal_jars),
            str(report.matched_internal_jars),
            str(len(report.missing_internal)),
            pct(report.matched_internal_jars, report.total_internal_jars),
        ],
        [
            "**Total embedded JARs**",
            f"**{report.total_embedded_jars}**",
            f"**{all_matched}**",
            f"**{all_missing}**",
            f"**{pct(all_matched, report.total_embedded_jars)}**",
        ],
    ]
    lines += md_table(
        "Coverage Summary",
        ["Category", "Embedded in Artifact", "Matched in SBOM", "Missing", "Coverage"],
        coverage_rows,
        ["---", "---:", "---:", "---:", "---:"],
    )

    lines += [
        "",
        "### Discrepancy Counts",
        "",
        f"- Missing external third-party JARs: **{len(report.missing_external)}**",
        f"- Missing wrapper bundles: **{len(report.missing_wrappers)}**",
        f"- Internal bundles with inlined third-party packages: **{len(report.inlined_third_party)}**",
        f"- Version mismatches: **{len(report.version_mismatches)}**",
        f"- Extra / unmatched SBOM components: **{len(report.extra_sbom_components)}**",
        f"- Missing internal OpenEMS bundles ({'checked' if report.include_internal else 'informational'}): **{len(report.missing_internal)}**",
    ]

    lines += md_table(
        "Missing External Third-Party JARs",
        ["Embedded Path", "Bundle-SymbolicName", "Version", "Maven GAVs"],
        _format_missing_rows(report.missing_external),
    )

    has_repo_purls = any("repo_upstream_purls" in item for item in report.missing_wrappers)
    wrapper_headers = ["Embedded Path", "Bundle-SymbolicName", "Version", "Embedded Maven GAVs"]
    if has_repo_purls:
        wrapper_headers.append("Resolved Upstream PURLs (Repo)")
    lines += md_table(
        "Missing OpenEMS Wrapper Bundles",
        wrapper_headers,
        _format_missing_rows(report.missing_wrappers, include_repo_purls=has_repo_purls),
    )

    has_vendored = any("vendored_libs" in item for item in report.inlined_third_party)
    inlined_headers = ["Embedded Path", "Bundle-SymbolicName", "Inlined Packages", "Class Files"]
    if has_vendored:
        inlined_headers.append("Vendored Libs (Repo)")
    inlined_rows: list[list[str]] = []
    for item in report.inlined_third_party:
        row = [
            f"`{item['path']}`",
            f"`{item['bundle_symbolic_name']}`" if item["bundle_symbolic_name"] else "—",
            ", ".join(f"`{pkg}`" for pkg in item["packages"]),
            str(item["class_count"]),
        ]
        if has_vendored:
            libs = ", ".join(f"`{lib}`" for lib in item.get("vendored_libs", []))
            row.append(libs or "—")
        inlined_rows.append(row)
    lines += md_table("Internal Bundles with Inlined Third-Party Packages", inlined_headers, inlined_rows)

    mismatch_rows = [
        [
            f"`{m['jar_path']}`",
            f"`{m['artifact_version']}`",
            f"`{m['sbom_component']}`",
            f"`{m['sbom_version']}`",
            f"`{m['match_reason']}`",
        ]
        for m in report.version_mismatches
    ]
    lines += md_table(
        "Version Mismatches",
        ["Embedded Path", "Artifact Version", "SBOM Component", "SBOM Version", "Match Strategy"],
        mismatch_rows,
    )

    extra_rows = [
        [
            f"`{c['component']}`",
            f"`{c['version']}`",
            ", ".join(f"`{path}`" for path in c["file_paths"]) or "—",
        ]
        for c in report.extra_sbom_components
    ]
    lines += md_table(
        "Extra / Unmatched SBOM Components",
        ["SBOM Component", "Version", "Reported File Paths"],
        extra_rows,
    )

    if report.include_internal:
        internal_rows = [
            [
                f"`{item['path']}`",
                f"`{item['bundle_symbolic_name']}`" if item["bundle_symbolic_name"] else "—",
                f"`{item['version']}`",
            ]
            for item in report.missing_internal
        ]
        lines += md_table(
            f"Missing Internal OpenEMS Bundles ({len(report.missing_internal)})",
            ["Embedded Path", "Bundle-SymbolicName", "Version"],
            internal_rows,
        )

    return "\n".join(lines) + "\n"


def format_ui_markdown(ui_report: dict[str, Any]) -> str:
    """Render a UI tarball verification report as GitHub-flavored Markdown."""
    status = "FAIL (discrepancies found)" if ui_report["has_discrepancies"] else "PASS (complete)"
    matched = ui_report["matched_bundled_packages"]
    total = ui_report["total_bundled_packages"]
    lines = [
        f"## SBOM Completeness Verification: `{os.path.basename(ui_report['artifact'])}`",
        "",
        f"- **Artifact:** `{ui_report['artifact']}` (via `3rdpartylicenses.txt`)",
        f"- **SBOM:** `{os.path.basename(ui_report['sbom'])}` (CycloneDX `{ui_report['sbom_spec_version']}`, `{ui_report['total_sbom_components']}` components)",
        f"- **Bundled packages matched:** `{matched} / {total}` ({pct(matched, total)})",
        f"- **Result:** **{status}**",
    ]
    missing_rows = [[f"`{pkg}`"] for pkg in ui_report["missing_bundled_packages"]]
    lines += md_table("Missing Bundled UI Packages", ["Package"], missing_rows)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments, run verification, and write optional Markdown/JSON reports."""
    parser = argparse.ArgumentParser(
        description="Verify CycloneDX JSON SBOM completeness against an OpenEMS JAR or UI tar archive."
    )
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
        if is_tar_artifact(args.artifact):
            ui_report = verify_ui_tarball(args.artifact, args.sbom)
            markdown = format_ui_markdown(ui_report)
            payload: dict[str, Any] = ui_report
            has_discrepancies = ui_report["has_discrepancies"]
        else:
            report = verify_sbom(
                args.artifact,
                args.sbom,
                include_internal=args.include_internal,
                repo_root=args.repo_root,
            )
            markdown = format_markdown(report)
            payload = asdict(report)
            has_discrepancies = report.has_discrepancies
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

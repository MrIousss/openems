"""Shared OpenEMS artifact, repository, and CycloneDX SBOM scanner.

Stdlib-only building blocks shared by:
  - Story 5 (verify_sbom.py): SBOM completeness verification.
  - Story 6 (BSI TR-03183-2): SBOM enrichment (SHA-512 hashes, BSI properties,
    missing wrapper PURLs/licenses, UI lockfile SHA-512 & deployable URIs).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import tarfile
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VERSION_RE = re.compile(r"-(\d+(?:\.\d+)+(?:[._-][A-Za-z0-9._-]+)?)$")
TAR_EXTENSIONS = (".tar.xz", ".tar.gz", ".tgz", ".tar")
_SRI_ALGS = {"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class EmbeddedJar:
    """Metadata for a single .jar embedded inside a built fat JAR."""

    path: str
    filename: str
    category: str  # "external" | "wrapper" | "internal"
    hashes: dict[str, str]
    bsn: str | None = None
    bundle_version: str | None = None
    bundle_vendor: str | None = None
    bundle_license: str | None = None
    bundle_doc_url: str | None = None
    fragment_host: str | None = None
    maven_gavs: list[tuple[str, str, str]] = field(default_factory=list)
    inlined_packages: list[str] = field(default_factory=list)
    inlined_class_count: int = 0
    has_class_files: bool = False

    @property
    def version(self) -> str:
        if len(self.maven_gavs) == 1 and self.maven_gavs[0][2]:
            return self.maven_gavs[0][2]
        if self.bundle_version:
            return self.bundle_version
        match = VERSION_RE.search(self.filename.removesuffix(".jar"))
        return match.group(1) if match else "unknown"

    @property
    def bsi_properties(self) -> dict[str, str]:
        """BSI TR-03183-2 v2.1.0 CycloneDX Property Taxonomy values."""
        return {
            "bsi:component:filename": self.filename,
            "bsi:component:executable": "executable" if self.has_class_files else "non-executable",
            "bsi:component:archive": "archive",
            "bsi:component:structured": "structured",
        }


@dataclass
class SbomComponent:
    """Normalized CycloneDX components[] entry keeping a reference to its raw JSON dict."""

    index: int
    group: str
    name: str
    version: str
    purl: str
    hashes: dict[str, str]
    file_paths: list[str]
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def label(self) -> str:
        if self.purl:
            return self.purl
        prefix = f"{self.group}:" if self.group else ""
        suffix = f"@{self.version}" if self.version else ""
        return f"{prefix}{self.name}{suffix}"


@dataclass
class JarSbomMatches:
    """Bidirectional JAR <-> SBOM match result."""

    jar_matches: dict[str, list[tuple[SbomComponent, str, str]]]  # jar.path -> [(comp, reason, expected_ver)]
    component_matches: dict[int, list[EmbeddedJar]]  # comp.index -> [EmbeddedJar]
    fragment_covered: dict[str, str]  # fragment jar.path -> matched host BSN
    unmatched_jars: list[EmbeddedJar]
    unmatched_components: list[SbomComponent]


# ---------------------------------------------------------------------------
# Artifact scanning (fat JARs & UI archives)
# ---------------------------------------------------------------------------


def compute_hashes(data: bytes) -> dict[str, str]:
    return {
        "SHA-1": hashlib.sha1(data).hexdigest(),
        "SHA-256": hashlib.sha256(data).hexdigest(),
        "SHA-512": hashlib.sha512(data).hexdigest(),
    }


def parse_manifest(raw: bytes) -> dict[str, str]:
    """Parse main attributes of META-INF/MANIFEST.MF (unfolding continuations, ignoring signature blocks)."""
    lines: list[str] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if not line.strip():
            if lines:
                break
            continue
        if line.startswith(" ") and lines:
            lines[-1] += line[1:]
        else:
            lines.append(line)
    return {k.strip(): v.strip() for line in lines if ":" in line for k, v in [line.split(":", 1)]}


def parse_pom_properties(raw: bytes) -> tuple[str, str, str] | None:
    props = {
        k.strip(): v.strip()
        for line in raw.decode("utf-8", errors="replace").splitlines()
        if "=" in line and not line.lstrip().startswith("#")
        for k, v in [line.split("=", 1)]
    }
    g, a, v = props.get("groupId", ""), props.get("artifactId", ""), props.get("version", "")
    return (g, a, v) if g and a else None


def extract_pom_gavs(zf: zipfile.ZipFile) -> list[tuple[str, str, str]]:
    return list(dict.fromkeys(
        gav for p in sorted(n for n in zf.namelist() if n.endswith("pom.properties"))
        if (gav := parse_pom_properties(zf.read(p)))
    ))


def classify_jar(filename: str, bsn: str | None) -> str:
    names = [n for n in (filename, bsn) if n]
    if any(n.startswith("io.openems.wrapper.") for n in names):
        return "wrapper"
    return "internal" if any(n.startswith("io.openems.") for n in names) else "external"


def find_inlined_packages(entries: list[str]) -> tuple[list[str], int]:
    """Find non-io.openems .class packages inlined inside an internal bundle."""
    pkgs: set[str] = set()
    count = 0
    for name in entries:
        if not name.endswith(".class") or name.startswith(("io/openems/", "META-INF/")) or name == "module-info.class":
            continue
        parts = name.split("/")[:-1]
        if not parts:
            continue
        count += 1
        depth = 3 if len(parts) >= 3 and parts[1] in ("github", "gitlab") else min(2, len(parts))
        pkgs.add(".".join(parts[:depth]))
    return sorted(pkgs), count


def extract_embedded_jars(artifact_path: Path) -> list[EmbeddedJar]:
    """Recursively inspect every .jar inside a fat JAR (including nested JARs)."""
    results: list[EmbeddedJar] = []

    def walk_zip(zf: zipfile.ZipFile, prefix: str) -> None:
        for entry in sorted(n for n in zf.namelist() if n.endswith(".jar")):
            full_path = f"{prefix}/{entry}" if prefix else entry
            data = zf.read(entry)
            filename = os.path.basename(entry)
            bsn = bundle_ver = vendor = lic = doc_url = frag_host = None
            gavs: list[tuple[str, str, str]] = []
            inlined_pkgs: list[str] = []
            inlined_count = 0
            has_classes = False

            try:
                with zipfile.ZipFile(io.BytesIO(data)) as inner:
                    names = inner.namelist()
                    has_classes = any(n.endswith(".class") for n in names)
                    if "META-INF/MANIFEST.MF" in names:
                        mf = parse_manifest(inner.read("META-INF/MANIFEST.MF"))
                        bsn = mf.get("Bundle-SymbolicName", "").split(";", 1)[0].strip() or None
                        bundle_ver = mf.get("Bundle-Version") or None
                        vendor = mf.get("Bundle-Vendor") or None
                        lic = mf.get("Bundle-License") or None
                        doc_url = mf.get("Bundle-DocURL") or None
                        frag_host = mf.get("Fragment-Host", "").split(";", 1)[0].strip() or None
                    gavs = extract_pom_gavs(inner)
                    category = classify_jar(filename, bsn)
                    if category == "internal":
                        inlined_pkgs, inlined_count = find_inlined_packages(names)
                    walk_zip(inner, full_path)
            except zipfile.BadZipFile:
                category = classify_jar(filename, bsn)

            results.append(EmbeddedJar(
                path=full_path, filename=filename, category=category, hashes=compute_hashes(data),
                bsn=bsn, bundle_version=bundle_ver, bundle_vendor=vendor, bundle_license=lic,
                bundle_doc_url=doc_url, fragment_host=frag_host, maven_gavs=gavs,
                inlined_packages=inlined_pkgs, inlined_class_count=inlined_count, has_class_files=has_classes,
            ))

    with zipfile.ZipFile(artifact_path) as root_zf:
        walk_zip(root_zf, "")
    return results


def scan_ui_tarball(artifact_path: Path) -> dict[str, str | None]:
    """Return {package_name: license} parsed from a UI tar archive's 3rdpartylicenses.txt."""
    with tarfile.open(artifact_path) as tf:
        member = next((m for m in tf.getmembers() if m.isfile() and os.path.basename(m.name) == "3rdpartylicenses.txt"), None)
        if not member or not (fh := tf.extractfile(member)):
            raise ValueError(f"3rdpartylicenses.txt not found inside {artifact_path}")
        txt = fh.read().decode("utf-8", errors="replace")

    pkgs: dict[str, str | None] = {}
    current: str | None = None
    for line in txt.splitlines():
        if m := re.match(r"^Package:\s*(.+?)\s*$", line):
            current = m.group(1)
            pkgs.setdefault(current, None)
        elif current and not pkgs[current] and (lm := re.match(r"^License:\s*(.+?)\s*$", line)):
            pkgs[current] = lm.group(1).strip('"')
    return dict(sorted(pkgs.items()))


# ---------------------------------------------------------------------------
# Repository scanning (cnf/pom.xml, *.bnd wrappers/libs, ui/package-lock.json)
# ---------------------------------------------------------------------------


def parse_bnd_file(path: Path) -> dict[str, str]:
    """Parse a bnd file, unfolding backslash continuations and ignoring # comments."""
    entries: dict[str, str] = {}
    key: str | None = None
    buf: list[str] = []

    def flush() -> None:
        nonlocal key, buf
        if key is not None:
            entries[key] = " ".join(p for p in buf if p)
        key, buf = None, []

    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            flush()
            continue
        if line.startswith("#"):
            continue
        if key is not None:
            cont = line.endswith("\\")
            buf.append(line[:-1].rstrip() if cont else line)
            if not cont:
                flush()
        elif m := re.match(r"^([A-Za-z0-9_.-]+)\s*[:=]\s*(.*)$", line):
            key, val = m.group(1), m.group(2).strip()
            cont = val.endswith("\\")
            buf = [val[:-1].rstrip() if cont else val]
            if not cont:
                flush()
    flush()
    return entries


def _extract_inlined_jars(props: dict[str, str]) -> list[str]:
    refs: list[str] = []
    for k, v in props.items():
        if k.lower() != "include-resource" and not k.lower().startswith("-includeresource"):
            continue
        for clause in v.split(","):
            target = clause.split(";", 1)[0].strip()
            if "=" in target:
                lhs, rhs = target.split("=", 1)
                if lhs.strip().startswith("OSGI-OPT/"):
                    continue
                target = rhs.strip()
            if target.startswith("@") and target.endswith(".jar"):
                refs.append(target[1:])
    return list(dict.fromkeys(refs))


def _safe_vendored_jar(bundle_dir: Path, rel_jar: str, repo_root: Path) -> dict[str, Any]:
    """Inspect a local @lib/*.jar only if its resolved path stays inside repo_root."""
    resolved_root = repo_root.resolve()
    rel = Path(rel_jar)
    if rel.is_absolute():
        return {"path": rel_jar, "hashes": {}, "maven_gavs": []}
    jar_path = (bundle_dir / rel).resolve()
    if not jar_path.is_relative_to(resolved_root):
        return {"path": rel_jar, "hashes": {}, "maven_gavs": []}
    repo_rel = jar_path.relative_to(resolved_root).as_posix()
    if not jar_path.is_file():
        return {"path": repo_rel, "hashes": {}, "maven_gavs": []}
    data = jar_path.read_bytes()
    gavs: list[tuple[str, str, str]] = []
    try:
        with zipfile.ZipFile(jar_path) as zf:
            gavs = extract_pom_gavs(zf)
    except zipfile.BadZipFile:
        pass
    return {"path": repo_rel, "hashes": compute_hashes(data), "maven_gavs": gavs}


def scan_pom_dependencies(repo_root: Path) -> list[tuple[str, str, str]]:
    """Return [(groupId, artifactId, version)] declared in cnf/pom.xml."""
    pom = repo_root / "cnf" / "pom.xml"
    if not pom.is_file():
        return []
    try:
        root = ET.fromstring(pom.read_text(encoding="utf-8"))
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XML in {pom}: {exc}") from exc
    ns = f"{{{m.group(1)}}}" if (m := re.match(r"^\{(.+)\}", root.tag)) else ""
    return [
        (g, a, (dep.findtext(f"{ns}version") or "").strip())
        for dep in root.findall(f".//{ns}dependency")
        if (g := (dep.findtext(f"{ns}groupId") or "").strip()) and (a := (dep.findtext(f"{ns}artifactId") or "").strip())
    ]


def scan_repo_metadata(repo_root: Path) -> dict[str, Any]:
    """Scan cnf/pom.xml, io.openems.wrapper/*.bnd, internal @lib/*.jar bundles, and ui/package-lock.json."""
    pom_deps = scan_pom_dependencies(repo_root)
    by_artifact: dict[str, tuple[str, str, str]] = {}

    wrapper_dir = repo_root / "io.openems.wrapper"
    if (root_bnd := wrapper_dir / "bnd.bnd").is_file():
        for clause in parse_bnd_file(root_bnd).get("-buildpath", "").split(","):
            parts = [p.strip() for p in clause.split(";") if p.strip()]
            if parts and ":" in parts[0]:
                g, a = (s.strip() for s in parts[0].split(":", 1))
                v = next((p.split("=", 1)[1].strip().strip("'\"") for p in parts[1:] if p.startswith("version=")), "")
                by_artifact.setdefault(a.lower(), (g, a, v))
    for g, a, v in pom_deps:
        by_artifact.setdefault(a.lower(), (g, a, v))

    wrappers: dict[str, dict[str, Any]] = {}
    if wrapper_dir.is_dir():
        for bnd in sorted(wrapper_dir.glob("*.bnd")):
            if bnd.name == "bnd.bnd":
                continue
            props = parse_bnd_file(bnd)
            bsn = props.get("Bundle-SymbolicName", "").split(";", 1)[0].strip() or f"io.openems.wrapper.{bnd.stem}"
            purls: list[str] = []
            vendored: list[dict[str, Any]] = []
            for ref in _extract_inlined_jars(props):
                if "/" in ref:
                    vinfo = _safe_vendored_jar(wrapper_dir, ref, repo_root)
                    vendored.append(vinfo)
                    purls.extend(build_maven_purl(*gav) for gav in vinfo["maven_gavs"])
                elif gav := by_artifact.get(VERSION_RE.sub("", Path(ref).stem).lower()):
                    purls.append(build_maven_purl(*gav))
            wrappers[bsn] = {
                "bsn": bsn,
                "version": props.get("Bundle-Version") or None,
                "license": props.get("Bundle-License") or None,
                "doc_url": props.get("Bundle-DocURL") or None,
                "fragment_host": props.get("Fragment-Host", "").split(";", 1)[0].strip() or None,
                "upstream_purls": list(dict.fromkeys(purls)),
                "vendored_libs": vendored,
            }

    internal_libs: dict[str, list[dict[str, Any]]] = {}
    for bdir in sorted(repo_root.glob("io.openems.*")):
        if bdir.is_dir() and bdir.name != "io.openems.wrapper" and (bnd := bdir / "bnd.bnd").is_file():
            refs = _extract_inlined_jars(parse_bnd_file(bnd))
            if refs:
                internal_libs[bdir.name] = [_safe_vendored_jar(bdir, r, repo_root) for r in refs]

    ui_packages: dict[str, dict[str, Any]] = {}
    if (lock := repo_root / "ui" / "package-lock.json").is_file():
        lock_data = json.loads(lock.read_text(encoding="utf-8"))
        for pkg_path, entry in (lock_data.get("packages") or {}).items():
            if not pkg_path or not isinstance(entry, dict) or entry.get("dev") or entry.get("devOptional"):
                continue
            idx = pkg_path.rfind("node_modules/")
            if idx == -1:
                continue
            name = entry.get("name") or pkg_path[idx + len("node_modules/") :]
            ver = str(entry.get("version") or "")
            if not name or not ver:
                continue
            hashes: dict[str, str] = {}
            for tok in str(entry.get("integrity") or "").split():
                if "-" in tok and (alg := _SRI_ALGS.get(tok.split("-", 1)[0].lower())):
                    try:
                        hashes[alg] = base64.b64decode(tok.split("-", 1)[1], validate=True).hex()
                    except ValueError:
                        pass
            ui_packages.setdefault(f"{name}@{ver}", {
                "name": name, "version": ver, "purl": build_npm_purl(name, ver),
                "license": entry.get("license"), "resolved": entry.get("resolved"), "hashes": hashes,
            })

    return {"pom_dependencies": pom_deps, "wrappers": wrappers, "internal_libs": internal_libs, "ui_packages": ui_packages}


# ---------------------------------------------------------------------------
# SBOM loading, PURL helpers & bidirectional JAR <-> SBOM matching
# ---------------------------------------------------------------------------


def parse_purl(purl: str) -> tuple[str, str, str]:
    """Extract (group, name, version) from a Package URL."""
    if not purl.startswith("pkg:"):
        return "", "", ""
    core = purl.split("?", 1)[0].split("#", 1)[0]
    rest = core.split("/", 1)[1] if "/" in core else ""
    last_slash, last_at = rest.rfind("/"), rest.rfind("@")
    rest, ver = (rest[:last_at], rest[last_at + 1 :]) if last_at > last_slash else (rest, "")
    group, name = rest.rsplit("/", 1) if "/" in rest else ("", rest)
    return urllib.parse.unquote(group), urllib.parse.unquote(name), urllib.parse.unquote(ver)


def build_maven_purl(group: str, artifact: str, version: str = "") -> str:
    v = f"@{urllib.parse.quote(version, safe='.-_+')}" if version else ""
    return f"pkg:maven/{urllib.parse.quote(group, safe='.-_')}/{urllib.parse.quote(artifact, safe='.-_')}{v}"


def build_npm_purl(name: str, version: str = "") -> str:
    v = f"@{urllib.parse.quote(version, safe='.-_+')}" if version else ""
    if name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        return f"pkg:npm/{urllib.parse.quote(scope, safe='')}/{urllib.parse.quote(pkg, safe='.-_')}{v}"
    return f"pkg:npm/{urllib.parse.quote(name, safe='.-_')}{v}"


def versions_compatible(a: str, b: str) -> bool:
    if not a or not b or a == "unknown":
        return True
    na, nb = re.sub(r"[-_]", ".", a.strip()), re.sub(r"[-_]", ".", b.strip())
    return na == nb or na.startswith(nb + ".") or nb.startswith(na + ".")


def load_sbom_document(sbom_path: Path, artifact_filename: str = "") -> tuple[dict[str, Any], list[SbomComponent]]:
    """Load CycloneDX JSON returning (raw_dict, normalized_components)."""
    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        found = data.get("bomFormat") if isinstance(data, dict) else type(data).__name__
        raise ValueError(f"Expected CycloneDX JSON object in {sbom_path}, got {found!r}")

    prefix = f"{artifact_filename}/" if artifact_filename else ""
    components: list[SbomComponent] = []
    for idx, c in enumerate(data.get("components", [])):
        if not isinstance(c, dict):
            continue
        purl = str(c.get("purl") or "")
        pg, pn, pv = parse_purl(purl)
        hashes = {
            str(h["alg"]).upper().replace("_", "-"): str(h["content"]).lower()
            for h in c.get("hashes") or [] if isinstance(h, dict) and h.get("alg") and h.get("content")
        }
        paths = list(dict.fromkeys(
            re.sub(r"^(?:\./)+", "", str(p["value"]).strip()).lstrip("/").removeprefix(prefix)
            for p in c.get("properties") or []
            if isinstance(p, dict) and p.get("value") and (
                p.get("name") in ("aquasecurity:trivy:FilePath", "bsi:component:filename")
                or (str(p.get("name", "")).startswith("syft:location:") and str(p.get("name", "")).endswith(":path"))
            )
        ))
        components.append(SbomComponent(
            idx, str(c.get("group") or pg), str(c.get("name") or pn), str(c.get("version") or pv), purl, hashes, paths, c
        ))
    return data, components


def load_sbom(sbom_path: Path, artifact_filename: str = "") -> tuple[str, list[SbomComponent]]:
    raw, components = load_sbom_document(sbom_path, artifact_filename)
    return str(raw.get("specVersion", "unknown")), components


def match_jars_to_sbom(embedded_jars: list[EmbeddedJar], sbom_components: list[SbomComponent]) -> JarSbomMatches:
    """Bidirectionally match embedded JARs to CycloneDX components (path -> hash -> GAV -> name -> Fragment-Host)."""
    by_path: dict[str, list[SbomComponent]] = {}
    by_hash: dict[tuple[str, str], list[SbomComponent]] = {}
    by_ga: dict[tuple[str, str], list[SbomComponent]] = {}
    by_name: dict[str, list[SbomComponent]] = {}
    for comp in sbom_components:
        for p in comp.file_paths:
            by_path.setdefault(p, []).append(comp)
        for alg, digest in comp.hashes.items():
            by_hash.setdefault((alg, digest), []).append(comp)
        if comp.group and comp.name:
            by_ga.setdefault((comp.group.lower(), comp.name.lower()), []).append(comp)
        if comp.name:
            by_name.setdefault(comp.name.lower(), []).append(comp)

    def conflicts(comp: SbomComponent, jar_path: str) -> bool:
        if not comp.file_paths:
            return False
        base = os.path.basename(jar_path)
        return jar_path not in comp.file_paths and base not in {os.path.basename(p) for p in comp.file_paths}

    def dedupe(hits: list[tuple[SbomComponent, str]]) -> list[tuple[SbomComponent, str]]:
        seen: set[int] = set()
        return [(c, r) for c, r in hits if not (c.index in seen or seen.add(c.index))]

    def match_one(jar: EmbeddedJar) -> list[tuple[SbomComponent, str]]:
        if hits := by_path.get(jar.path):
            return dedupe([(c, "file_path") for c in hits])
        for alg in ("SHA-512", "SHA-256", "SHA-1"):
            if (d := jar.hashes.get(alg)) and (hits := by_hash.get((alg, d))):
                return dedupe([(c, alg.lower()) for c in hits])
        if gav_hits := [
            (c, "maven_gav")
            for g, a, _ in jar.maven_gavs
            for c in by_ga.get((g.lower(), a.lower()), [])
            if not conflicts(c, jar.path)
        ]:
            return dedupe(gav_hits)
        stem = VERSION_RE.sub("", jar.filename.removesuffix(".jar")).lower()
        for cand in dict.fromkeys(([jar.bsn.lower()] if jar.bsn else []) + [stem]):
            if eligible := [c for c in by_name.get(cand, []) if not conflicts(c, jar.path)]:
                return dedupe([(c, "name_fallback") for c in eligible])
        return []

    jar_matches: dict[str, list[tuple[SbomComponent, str, str]]] = {}
    component_matches: dict[int, list[EmbeddedJar]] = {}
    matched_hosts: set[str] = set()
    unmatched_pass1: list[EmbeddedJar] = []

    for jar in embedded_jars:
        hits = match_one(jar)
        if not hits:
            unmatched_pass1.append(jar)
            continue
        if jar.bsn:
            matched_hosts.add(jar.bsn)
        gav_vers = {(g.lower(), a.lower()): v for g, a, v in jar.maven_gavs if v}
        jar_matches[jar.path] = []
        for comp, reason in hits:
            expected = gav_vers.get((comp.group.lower(), comp.name.lower()), jar.version if len(jar.maven_gavs) <= 1 else "")
            jar_matches[jar.path].append((comp, reason, expected))
            component_matches.setdefault(comp.index, []).append(jar)

    fragment_covered: dict[str, str] = {}
    unmatched_jars: list[EmbeddedJar] = []
    for jar in unmatched_pass1:
        if jar.fragment_host and jar.fragment_host in matched_hosts:
            fragment_covered[jar.path] = jar.fragment_host
        else:
            unmatched_jars.append(jar)

    jar_names = {j.filename for j in embedded_jars}
    unmatched_components = [
        c for c in sbom_components
        if c.index not in component_matches and not any(os.path.basename(fp) in jar_names for fp in c.file_paths)
    ]
    return JarSbomMatches(jar_matches, component_matches, fragment_covered, unmatched_jars, unmatched_components)

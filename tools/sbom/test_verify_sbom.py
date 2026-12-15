#!/usr/bin/env python3
"""Unit tests for tools/sbom/verify_sbom.py (standard library unittest)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_sbom


def build_jar_bytes(
    manifest: str | None = None,
    pom_properties: dict[str, str] | None = None,
    nested_jars: dict[str, bytes] | None = None,
    extra_entries: dict[str, bytes] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        if manifest is not None:
            zf.writestr("META-INF/MANIFEST.MF", manifest)
        if pom_properties:
            for path, content in pom_properties.items():
                zf.writestr(path, content)
        if nested_jars:
            for path, content in nested_jars.items():
                zf.writestr(path, content)
        if extra_entries:
            for path, content in extra_entries.items():
                zf.writestr(path, content)
    return buf.getvalue()


def build_fat_jar(dest: Path, entries: dict[str, bytes]) -> None:
    with zipfile.ZipFile(dest, "w") as zf:
        for path, data in entries.items():
            zf.writestr(path, data)


def write_sbom(dest: Path, components: list[dict]) -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": components,
    }
    dest.write_text(json.dumps(sbom, indent=2), encoding="utf-8")


class VerifySbomTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_complete_sbom_passes(self) -> None:
        ext_jar = build_jar_bytes(
            manifest="Bundle-SymbolicName: com.example.foo\nBundle-Version: 1.2.3\n",
            pom_properties={
                "META-INF/maven/com.example/foo/pom.properties": (
                    "groupId=com.example\nartifactId=foo\nversion=1.2.3\n"
                )
            },
        )
        wrapper_fragment = build_jar_bytes(
            manifest=(
                "Bundle-SymbolicName: io.openems.wrapper.foo\n"
                "Bundle-Version: 0\n"
                'Fragment-Host: com.example.foo;bundle-version="1.2.3"\n'
            )
        )
        internal_jar = build_jar_bytes(
            manifest="Bundle-SymbolicName: io.openems.edge.common\nBundle-Version: 1.0.0\n"
        )

        artifact = self.root / "openems-edge.jar"
        build_fat_jar(
            artifact,
            {
                "jar/foo-1.2.3.jar": ext_jar,
                "jar/io.openems.wrapper.foo.jar": wrapper_fragment,
                "jar/io.openems.edge.common.jar": internal_jar,
            },
        )

        sbom = self.root / "edge.cdx.json"
        write_sbom(
            sbom,
            [
                {
                    "bom-ref": "pkg:maven/com.example/foo@1.2.3",
                    "type": "library",
                    "group": "com.example",
                    "name": "foo",
                    "version": "1.2.3",
                    "purl": "pkg:maven/com.example/foo@1.2.3",
                    "hashes": [
                        {"alg": "SHA-1", "content": hashlib.sha1(ext_jar).hexdigest()}
                    ],
                    "properties": [
                        {
                            "name": "aquasecurity:trivy:FilePath",
                            "value": "openems-edge.jar/jar/foo-1.2.3.jar",
                        }
                    ],
                }
            ],
        )

        report = verify_sbom.verify_sbom(artifact, sbom, include_internal=False)
        self.assertFalse(report.has_discrepancies)
        self.assertEqual(report.matched_external_jars, 1)
        self.assertEqual(report.matched_wrapper_jars, 1)
        self.assertEqual(len(report.missing_internal), 1)
        self.assertEqual(len(report.version_mismatches), 0)
        self.assertEqual(len(report.extra_sbom_components), 0)

        # Requiring internal bundles should fail when io.openems.edge.common is absent
        report_strict = verify_sbom.verify_sbom(artifact, sbom, include_internal=True)
        self.assertTrue(report_strict.has_discrepancies)

    def test_detects_missing_external_wrapper_version_mismatch_and_extra(self) -> None:
        ext_present = build_jar_bytes(
            pom_properties={
                "META-INF/maven/org.demo/alpha/pom.properties": (
                    "groupId=org.demo\nartifactId=alpha\nversion=2.0.0\n"
                )
            }
        )
        ext_missing = build_jar_bytes(
            pom_properties={
                "META-INF/maven/org.demo/beta/pom.properties": (
                    "groupId=org.demo\nartifactId=beta\nversion=1.0.0\n"
                )
            }
        )
        wrapper_missing = build_jar_bytes(
            manifest="Bundle-SymbolicName: io.openems.wrapper.missinglib\nBundle-Version: 3.1.0\n"
        )

        artifact = self.root / "openems-edge.jar"
        build_fat_jar(
            artifact,
            {
                "jar/alpha-2.0.0.jar": ext_present,
                "jar/beta-1.0.0.jar": ext_missing,
                "jar/io.openems.wrapper.missinglib.jar": wrapper_missing,
            },
        )

        sbom = self.root / "edge.cdx.json"
        write_sbom(
            sbom,
            [
                {
                    "type": "library",
                    "group": "org.demo",
                    "name": "alpha",
                    "version": "1.9.0",  # intentional version mismatch
                    "purl": "pkg:maven/org.demo/alpha@1.9.0",
                },
                {
                    "type": "library",
                    "group": "org.phantom",
                    "name": "ghost",
                    "version": "0.1.0",
                    "purl": "pkg:maven/org.phantom/ghost@0.1.0",
                },
            ],
        )

        report = verify_sbom.verify_sbom(artifact, sbom)
        self.assertTrue(report.has_discrepancies)
        self.assertEqual(len(report.missing_external), 1)
        self.assertEqual(report.missing_external[0]["filename"], "beta-1.0.0.jar")
        self.assertEqual(len(report.missing_wrappers), 1)
        self.assertEqual(report.missing_wrappers[0]["filename"], "io.openems.wrapper.missinglib.jar")
        self.assertEqual(len(report.version_mismatches), 1)
        self.assertEqual(report.version_mismatches[0]["artifact_version"], "2.0.0")
        self.assertEqual(report.version_mismatches[0]["sbom_version"], "1.9.0")
        self.assertEqual(len(report.extra_sbom_components), 1)
        self.assertEqual(report.extra_sbom_components[0]["name"], "ghost")

    def test_nested_jar_is_discovered(self) -> None:
        nested = build_jar_bytes(
            pom_properties={
                "META-INF/maven/biz.aQute.bnd/launcher.pre/pom.properties": (
                    "groupId=biz.aQute.bnd\nartifactId=launcher.pre\nversion=7.5.0\n"
                )
            }
        )
        outer = build_jar_bytes(
            pom_properties={
                "META-INF/maven/biz.aQute.bnd/launcher/pom.properties": (
                    "groupId=biz.aQute.bnd\nartifactId=launcher\nversion=7.5.0\n"
                )
            },
            nested_jars={"launcher.pre.jar": nested},
        )
        artifact = self.root / "openems-edge.jar"
        build_fat_jar(artifact, {"jar/launcher-7.5.0.jar": outer})

        sbom = self.root / "edge.cdx.json"
        write_sbom(
            sbom,
            [
                {
                    "type": "library",
                    "group": "biz.aQute.bnd",
                    "name": "launcher",
                    "version": "7.5.0",
                    "purl": "pkg:maven/biz.aQute.bnd/launcher@7.5.0",
                }
            ],
        )

        report = verify_sbom.verify_sbom(artifact, sbom)
        self.assertEqual(report.total_external_jars, 2)
        self.assertEqual(len(report.missing_external), 1)
        self.assertEqual(
            report.missing_external[0]["path"],
            "jar/launcher-7.5.0.jar/launcher.pre.jar",
        )

    def test_inlined_third_party_classes_in_internal_bundle_are_flagged(self) -> None:
        internal_with_shaded = build_jar_bytes(
            manifest="Bundle-SymbolicName: io.openems.edge.controller.generic.jsonlogic\nBundle-Version: 1.0.0\n",
            extra_entries={
                "io/openems/edge/controller/generic/jsonlogic/MyController.class": b"\xca\xfe\xba\xbe",
                "io/github/meiskalt7/jsonlogic/JsonLogic.class": b"\xca\xfe\xba\xbe",
            },
        )
        artifact = self.root / "openems-edge.jar"
        build_fat_jar(artifact, {"jar/io.openems.edge.controller.generic.jsonlogic.jar": internal_with_shaded})

        sbom = self.root / "empty.cdx.json"
        write_sbom(sbom, [])

        report = verify_sbom.verify_sbom(artifact, sbom, include_internal=False)
        self.assertTrue(report.has_discrepancies)
        self.assertEqual(len(report.inlined_third_party), 1)
        self.assertEqual(report.inlined_third_party[0]["packages"], ["io.github.meiskalt7"])
        self.assertEqual(report.inlined_third_party[0]["class_count"], 1)

        # Regression test: inlined third-party classes are still flagged even if the internal bundle matches the SBOM.
        write_sbom(
            sbom,
            [
                {
                    "type": "library",
                    "name": "io.openems.edge.controller.generic.jsonlogic",
                    "version": "1.0.0",
                    "properties": [
                        {
                            "name": "aquasecurity:trivy:FilePath",
                            "value": "openems-edge.jar/jar/io.openems.edge.controller.generic.jsonlogic.jar",
                        }
                    ],
                }
            ],
        )
        matched_report = verify_sbom.verify_sbom(artifact, sbom, include_internal=False)
        self.assertTrue(matched_report.has_discrepancies)
        self.assertEqual(matched_report.matched_internal_jars, 1)
        self.assertEqual(len(matched_report.inlined_third_party), 1)

    def test_ui_tarball_verification(self) -> None:
        tar_path = self.root / "openems-ui.tar.xz"
        lic_bytes = b"Package: date-fns\nLicense: MIT\n\nPackage: @angular/core\nLicense: MIT\n"
        with tarfile.open(tar_path, "w:xz") as tf:
            info = tarfile.TarInfo("openems-ui/3rdpartylicenses.txt")
            info.size = len(lic_bytes)
            tf.addfile(info, io.BytesIO(lic_bytes))

        sbom = self.root / "ui.cdx.json"
        write_sbom(
            sbom,
            [
                {"type": "library", "name": "date-fns", "version": "4.0.0"},
                {"type": "library", "group": "@angular", "name": "core", "version": "19.0.0"},
            ],
        )
        ok = verify_sbom.verify_ui_tarball(tar_path, sbom)
        self.assertFalse(ok["has_discrepancies"])
        self.assertEqual(ok["matched_bundled_packages"], 2)

        write_sbom(sbom, [{"type": "library", "name": "date-fns", "version": "4.0.0"}])
        missing = verify_sbom.verify_ui_tarball(tar_path, sbom)
        self.assertTrue(missing["has_discrepancies"])
        self.assertEqual(missing["missing_bundled_packages"], ["@angular/core"])

        md_out = self.root / "ui.md"
        with contextlib.redirect_stdout(io.StringIO()):
            rc = verify_sbom.main(
                ["--artifact", str(tar_path), "--sbom", str(sbom), "--markdown-output", str(md_out)]
            )
        self.assertEqual(rc, 1)
        self.assertIn("Missing Bundled UI Packages", md_out.read_text(encoding="utf-8"))

    def test_manifest_unfolding_purl_and_version_normalization(self) -> None:
        mf = verify_sbom.parse_manifest(
            b"Bundle-SymbolicName: io.openems.edge.very.long.\n name.continued\nBundle-Version: 1.2.3\n"
        )
        self.assertEqual(mf["Bundle-SymbolicName"], "io.openems.edge.very.long.name.continued")
        self.assertEqual(verify_sbom.parse_purl("pkg:npm/@angular/core"), ("@angular", "core", ""))
        self.assertEqual(verify_sbom.parse_purl("pkg:npm/@angular/core@19.0.0"), ("@angular", "core", "19.0.0"))
        self.assertTrue(verify_sbom.versions_compatible("33.8.0-jre", "33.8.0.jre"))
        self.assertFalse(verify_sbom.versions_compatible("1.0.0", "2.0.0"))

    def test_cli_error_exit_code_2(self) -> None:
        missing_path = self.root / "does-not-exist.jar"
        valid_sbom = self.root / "valid.cdx.json"
        write_sbom(valid_sbom, [])
        bad_json = self.root / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        non_cdx = self.root / "spdx.json"
        non_cdx.write_text(json.dumps({"bomFormat": "SPDX"}), encoding="utf-8")
        corrupt_jar = self.root / "corrupt.jar"
        corrupt_jar.write_bytes(b"not a zip")
        empty_tar = self.root / "empty-ui.tar.xz"
        with tarfile.open(empty_tar, "w:xz"):
            pass

        cases = [
            (missing_path, valid_sbom),
            (corrupt_jar, valid_sbom),
            (corrupt_jar, bad_json),
            (empty_tar, non_cdx),
            (empty_tar, valid_sbom),
        ]
        for artifact, sbom in cases:
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(verify_sbom.main(["--artifact", str(artifact), "--sbom", str(sbom)]), 2)

    def test_cli_exit_codes_and_outputs(self) -> None:
        ext_jar = build_jar_bytes(
            pom_properties={
                "META-INF/maven/com.example/only/pom.properties": (
                    "groupId=com.example\nartifactId=only\nversion=1.0.0\n"
                )
            }
        )
        artifact = self.root / "openems-edge.jar"
        build_fat_jar(artifact, {"jar/only-1.0.0.jar": ext_jar})

        sbom = self.root / "empty.cdx.json"
        write_sbom(sbom, [])

        md_out = self.root / "report.md"
        json_out = self.root / "report.json"

        with contextlib.redirect_stdout(io.StringIO()):
            rc_fail = verify_sbom.main(
                [
                    "--artifact",
                    str(artifact),
                    "--sbom",
                    str(sbom),
                    "--markdown-output",
                    str(md_out),
                    "--json-output",
                    str(json_out),
                ]
            )
        self.assertEqual(rc_fail, 1)
        self.assertTrue(md_out.is_file())
        self.assertTrue(json_out.is_file())
        parsed = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(len(parsed["missing_external"]), 1)

        with contextlib.redirect_stdout(io.StringIO()):
            rc_nofail = verify_sbom.main(
                [
                    "--artifact",
                    str(artifact),
                    "--sbom",
                    str(sbom),
                    "--no-fail",
                ]
            )
        self.assertEqual(rc_nofail, 0)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for sbom_common.py, jar_scanner.py, and ui_scanner.py."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import jar_scanner
import sbom_common
import ui_scanner
import verify_sbom
from test_verify_sbom import build_fat_jar, build_jar_bytes, write_sbom


class ModularSbomScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_repo(self) -> Path:
        repo = self.root / "repo"
        (repo / "cnf").mkdir(parents=True)
        (repo / "cnf" / "pom.xml").write_text(
            '<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies>'
            "<dependency><groupId>com.squareup.retrofit2</groupId><artifactId>retrofit</artifactId><version>3.0.0</version></dependency>"
            "</dependencies></project>",
            encoding="utf-8",
        )
        wdir = repo / "io.openems.wrapper"
        (wdir / "lib").mkdir(parents=True)
        (wdir / "bnd.bnd").write_text(
            "-buildpath: \\\n\tcom.squareup.retrofit2:retrofit;version='3.0.0',\\\n\tinfo.faljse:SDNotify;version='1.6.0'\n",
            encoding="utf-8",
        )
        (wdir / "retrofit2.bnd").write_text(
            "Bundle-License: https://opensource.org/licenses/Apache-2.0\nBundle-Version: 3.0.0\n"
            "Include-Resource: \\\n\t# inline comment\n\t@retrofit-3.0.0.jar,\\\n",
            encoding="utf-8",
        )
        (wdir / "sdnotify.bnd").write_text("Bundle-Version: 1.6\nInclude-Resource: @SDNotify-1.6.jar\n", encoding="utf-8")

        idir = repo / "io.openems.edge.controller.generic.jsonlogic"
        (idir / "lib").mkdir(parents=True)
        (idir / "lib" / "json-logic-java-1.0.0.jar").write_bytes(build_jar_bytes())
        (idir / "bnd.bnd").write_text("-includeresource.jl: @lib/json-logic-java-1.0.0.jar; lib:=true\n", encoding="utf-8")

        (repo / "ui").mkdir()
        sri = "sha512-" + base64.b64encode(hashlib.sha512(b"pkg").digest()).decode("ascii")
        (repo / "ui" / "package-lock.json").write_text(json.dumps({
            "packages": {
                "": {"name": "openems-ui", "version": "2027.1.0-SNAPSHOT"},
                "node_modules/@angular/core": {
                    "version": "22.2.5",
                    "license": "MIT",
                    "integrity": sri,
                    "resolved": "https://registry.npmjs.org/@angular/core/-/core-22.2.5.tgz",
                },
                "node_modules/eslint": {"version": "9.0.0", "dev": True},
                "node_modules/fsevents": {"version": "2.3.3", "devOptional": True},
            }
        }), encoding="utf-8")
        return repo

    def test_jar_sha512_bsi_properties_and_signed_manifest(self) -> None:
        exec_jar = build_jar_bytes(
            manifest="Bundle-SymbolicName: com.example.a\nBundle-Vendor: Acme\nBundle-Version: 1.0.0\n\nName: Foo.class\nBundle-Version: 9.9.9\n",
            extra_entries={"com/example/Foo.class": b"\xca\xfe\xba\xbe"},
        )
        res_jar = build_jar_bytes(
            manifest="Bundle-SymbolicName: com.example.res\nBundle-Version: 1.0.0\n",
            extra_entries={"assets/data.txt": b"hi"},
        )
        artifact = self.root / "openems-edge.jar"
        build_fat_jar(artifact, {"jar/a-1.0.0.jar": exec_jar, "jar/res-1.0.0.jar": res_jar})
        by_name = {j.filename: j for j in jar_scanner.extract_embedded_jars(artifact)}

        self.assertEqual(by_name["a-1.0.0.jar"].bundle_version, "1.0.0")
        self.assertEqual(by_name["a-1.0.0.jar"].hashes["SHA-512"], hashlib.sha512(exec_jar).hexdigest())
        self.assertEqual(by_name["a-1.0.0.jar"].bsi_properties, {
            "bsi:component:filename": "a-1.0.0.jar",
            "bsi:component:executable": "executable",
            "bsi:component:archive": "archive",
            "bsi:component:structured": "structured",
        })
        self.assertEqual(by_name["res-1.0.0.jar"].bsi_properties["bsi:component:executable"], "non-executable")

    def test_java_repo_scan_and_traversal_guard(self) -> None:
        repo = self._make_repo()
        outside = self.root / "secret.jar"
        outside.write_bytes(build_jar_bytes(extra_entries={"s.txt": b"secret"}))
        evil = repo / "io.openems.edge.evil"
        evil.mkdir()
        (evil / "bnd.bnd").write_text(f"Include-Resource: @../../secret.jar, @{outside}\n", encoding="utf-8")

        meta = jar_scanner.scan_java_repo_metadata(repo)
        self.assertEqual(
            meta["wrappers"]["io.openems.wrapper.retrofit2"]["upstream_purls"],
            ["pkg:maven/com.squareup.retrofit2/retrofit@3.0.0"],
        )
        self.assertEqual(
            meta["wrappers"]["io.openems.wrapper.sdnotify"]["upstream_purls"],
            ["pkg:maven/info.faljse/SDNotify@1.6.0"],
        )
        for vlib in meta["internal_libs"]["io.openems.edge.evil"]:
            self.assertEqual(vlib["hashes"], {})

    def test_ui_lockfile_scan_filters_dev_and_decodes_sha512(self) -> None:
        repo = self._make_repo()
        ui_pkgs = ui_scanner.scan_ui_lockfile(repo)
        self.assertEqual(list(ui_pkgs.keys()), ["@angular/core@22.2.5"])
        self.assertEqual(
            ui_pkgs["@angular/core@22.2.5"]["hashes"]["SHA-512"],
            hashlib.sha512(b"pkg").hexdigest(),
        )
        self.assertEqual(
            ui_pkgs["@angular/core@22.2.5"]["resolved"],
            "https://registry.npmjs.org/@angular/core/-/core-22.2.5.tgz",
        )

    def test_bidirectional_match_and_repo_annotated_verification(self) -> None:
        repo = self._make_repo()
        ext_jar = build_jar_bytes(
            manifest="Bundle-SymbolicName: com.example.foo\nBundle-Version: 1.0.0\n",
            extra_entries={"a/B.class": b"\x00"},
        )
        wrap_jar = build_jar_bytes(
            manifest="Bundle-SymbolicName: io.openems.wrapper.retrofit2\nBundle-Version: 3.0.0\n"
        )
        artifact = self.root / "openems-edge.jar"
        build_fat_jar(artifact, {"jar/foo-1.0.0.jar": ext_jar, "jar/io.openems.wrapper.retrofit2.jar": wrap_jar})

        sbom = self.root / "edge.cdx.json"
        write_sbom(sbom, [{
            "type": "library",
            "group": "com.example",
            "name": "foo",
            "version": "1.0.0",
            "purl": "pkg:maven/com.example/foo@1.0.0",
            "hashes": [{"alg": "SHA-512", "content": hashlib.sha512(ext_jar).hexdigest()}],
        }])

        raw, comps = sbom_common.load_sbom_document(sbom, artifact.name)
        matches = jar_scanner.match_jars_to_sbom(jar_scanner.extract_embedded_jars(artifact), comps)
        self.assertEqual(matches.component_matches[0][0].path, "jar/foo-1.0.0.jar")

        # In-place mutation via comp.raw updates raw JSON for BSI enrichment.
        comps[0].raw["properties"] = [
            {"name": k, "value": v} for k, v in matches.component_matches[0][0].bsi_properties.items()
        ]
        self.assertEqual(raw["components"][0]["properties"][0]["value"], "foo-1.0.0.jar")

        report = verify_sbom.verify_sbom(artifact, sbom, repo_root=repo)
        self.assertEqual(
            report.missing_wrappers[0]["repo_upstream_purls"],
            ["pkg:maven/com.squareup.retrofit2/retrofit@3.0.0"],
        )
        self.assertIn("Resolved Upstream PURLs (Repo)", verify_sbom.format_markdown(report))

    def test_error_handling_non_dict_sbom_malformed_pom_and_missing_repo(self) -> None:
        artifact = self.root / "openems-edge.jar"
        build_fat_jar(artifact, {})
        arr_sbom = self.root / "arr.cdx.json"
        arr_sbom.write_text("[]", encoding="utf-8")
        ok_sbom = self.root / "ok.cdx.json"
        write_sbom(ok_sbom, [])
        bad_repo = self.root / "bad_repo"
        (bad_repo / "cnf").mkdir(parents=True)
        (bad_repo / "cnf" / "pom.xml").write_text("<project><broken>", encoding="utf-8")

        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(verify_sbom.main(["--artifact", str(artifact), "--sbom", str(arr_sbom)]), 2)
            self.assertEqual(
                verify_sbom.main(["--artifact", str(artifact), "--sbom", str(ok_sbom), "--repo-root", str(self.root / "nope")]),
                2,
            )
            self.assertEqual(
                verify_sbom.main(["--artifact", str(artifact), "--sbom", str(ok_sbom), "--repo-root", str(bad_repo)]),
                2,
            )


if __name__ == "__main__":
    unittest.main()

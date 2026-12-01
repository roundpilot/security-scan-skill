#!/usr/bin/env python3
"""Test suite for assets/validate_findings.py."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VALIDATOR = os.path.join(ROOT, "skills", "security-scan", "assets", "validate_findings.py")
VALID = os.path.join(HERE, "fixtures", "valid.json")
sys.path.insert(0, os.path.dirname(VALIDATOR))

from finding_id import finding_id  # noqa: E402


def load_valid():
    with open(VALID, encoding="utf-8") as fh:
        return json.load(fh)


def validate_path(path, env=None):
    proc = subprocess.run(
        [sys.executable, VALIDATOR, path], capture_output=True, encoding="utf-8", env=env
    )
    return proc.returncode, proc.stdout + proc.stderr


def validate_doc(doc, env=None):
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        return validate_path(path, env)
    finally:
        os.unlink(path)


class TestHappyPath(unittest.TestCase):
    def test_canonical_fixture_is_valid(self):
        code, out = validate_path(VALID)
        self.assertEqual(code, 0, out)
        self.assertIn("OK", out)


class TestVulnClassChecks(unittest.TestCase):
    def test_unknown_vuln_class_rejected(self):
        doc = load_valid()
        doc["findings"][0]["vuln_class"] = "sql-injection"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("not in", out)


class TestValidatorRobustness(unittest.TestCase):
    def test_non_object_root_reports_violation_not_crash(self):
        # Finding 1: a non-dict root (but valid JSON) must not crash the
        # validator with an AttributeError from doc.get(...). It should be
        # reported as an ordinary schema violation and exit 1.
        for bad_root in ([], None, "hello", 42):
            with self.subTest(root=bad_root):
                code, out = validate_doc(bad_root)
                self.assertEqual(code, 1, out)
                self.assertNotIn("Traceback", out)
                self.assertIn("expected type object", out)

    def test_pattern_rejects_trailing_newline(self):
        # Finding 3: re.match lets $-anchored patterns accept a trailing
        # newline. re.fullmatch must reject it.
        doc = load_valid()
        doc["findings"][0]["sink_ref"] = doc["findings"][0]["sink_ref"] + "\n"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("does not match pattern", out)

    def test_missing_schema_version_no_phantom_error(self):
        # Finding 4: an absent schema_version key should surface only the
        # "missing required property" violation, not also a misleading
        # "unknown schema_version None" one.
        doc = load_valid()
        del doc["schema_version"]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertNotIn("unknown schema_version", out)
        self.assertIn("missing required property 'schema_version'", out)
        self.assertIn("1 violation(s)", out)

    def test_line_start_zero_rejected(self):
        # Finding 5: line numbers are 1-based; 0 must be below minimum.
        doc = load_valid()
        doc["findings"][0]["line_start"] = 0
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("below minimum", out)

    def test_run_n_negative_rejected(self):
        # Finding 5: run.n cannot be negative.
        doc = load_valid()
        doc["run"]["n"] = -1
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("below minimum", out)

    def test_cwe_requires_canonical_format(self):
        # Finding 6: cwe must match ^CWE-[0-9]+$ so the same defect hashes
        # the same way across runs regardless of how it was spelled.
        doc = load_valid()
        doc["findings"][0]["cwe"] = "89"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("does not match pattern", out)

    def test_cwe_null_still_allowed(self):
        # Finding 6: cwe stays nullable; null must not be run through the
        # new pattern check.
        doc = load_valid()
        finding = doc["findings"][0]
        finding["cwe"] = None
        finding["id"] = finding_id(finding["file"], None, finding["sink_symbol"])  # cwe is an id input
        doc["chains"][0]["steps"] = [finding["id"]]
        code, out = validate_doc(doc)
        self.assertEqual(code, 0, out)

    def test_non_string_schema_version_single_violation(self):
        # Finding 7: a present-but-non-string schema_version (e.g. null)
        # must surface only the walk() type-mismatch violation, not also
        # a misleading "unknown schema_version None" one from the
        # known-versions check.
        doc = load_valid()
        doc["schema_version"] = None
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertNotIn("unknown schema_version", out)
        self.assertIn("expected type string, got NoneType", out)
        self.assertIn("1 violation(s)", out)

    def test_non_string_id_in_cross_checks_no_crash(self):
        # Additional hardening found alongside the cross_checks work: a
        # finding id, chain step, or duplicate_of that is a JSON array or
        # object (not a string) must not crash the set/dict membership
        # tests in cross_checks with an unhashable-type TypeError. It
        # should surface as an ordinary walk() type violation instead.
        mutations = {
            "finding_id_is_list": lambda doc: doc["findings"][0].__setitem__(
                "id", ["not", "a", "string"]
            ),
            "chain_step_is_dict": lambda doc: doc["chains"][0]["steps"].__setitem__(
                0, {"nested": "dict"}
            ),
            "duplicate_of_is_list": lambda doc: (
                doc["rejected"][0].__setitem__("reason_code", "DUPLICATE_OF"),
                doc["rejected"][0].__setitem__("duplicate_of", [1, 2]),
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                doc = load_valid()
                mutate(doc)
                code, out = validate_doc(doc)
                self.assertEqual(code, 1, out)
                self.assertNotIn("Traceback", out)
                self.assertIn("expected type", out)


class TestSchemaChecks(unittest.TestCase):
    def test_bad_enum_rejected(self):
        doc = load_valid()
        doc["findings"][0]["severity"]["overall"] = "catastrophic"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("not in", out)

    def test_extra_property_rejected(self):
        doc = load_valid()
        doc["findings"][0]["surprise"] = "unexpected"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("additional property not allowed", out)

    def test_missing_required_rejected(self):
        doc = load_valid()
        del doc["findings"][0]["intended_behavior"]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("missing required property 'intended_behavior'", out)

    def test_bad_cvss_rejected(self):
        doc = load_valid()
        doc["findings"][0]["cvss_vector"] = "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("does not match pattern", out)

    def test_confidence_out_of_range_rejected(self):
        doc = load_valid()
        doc["findings"][0]["confidence"]["score"] = 1.4
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("above maximum", out)

    def test_bad_ref_format_rejected(self):
        doc = load_valid()
        doc["findings"][0]["sink_ref"] = "app/routes.py"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("does not match pattern", out)

    def test_unknown_schema_version_rejected(self):
        doc = load_valid()
        doc["schema_version"] = "9.9"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("unknown schema_version", out)


class TestCrossChecks(unittest.TestCase):
    def test_duplicate_id_rejected(self):
        doc = load_valid()
        doc["rejected"][0]["id"] = doc["findings"][0]["id"]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("duplicate id", out)

    def test_dangling_chain_step_rejected(self):
        doc = load_valid()
        doc["chains"][0]["steps"] = ["deadbeefdeadbeef"]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("dangling finding id", out)

    def test_dangling_duplicate_of_rejected(self):
        doc = load_valid()
        doc["rejected"][0]["reason_code"] = "DUPLICATE_OF"
        doc["rejected"][0]["duplicate_of"] = "deadbeefdeadbeef"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("must reference an existing finding id", out)

    def test_coverage_inconsistent_rejected(self):
        doc = load_valid()
        doc["coverage"]["chunks_completed"] = 99
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("exceeds chunks_planned", out)

    def test_truthy_scalar_containers_do_not_crash(self):
        # Finding 1: "doc.get(x) or []" only rescues *falsy* values (None,
        # 0, "", missing key). A truthy scalar -- 5, 3.14, True -- sails
        # through unrescued and lands in enumerate()/a set comprehension,
        # raising an uncaught TypeError instead of a clean violation. Each
        # of the four containers must instead degrade to walk()'s ordinary
        # type-mismatch report.
        mutations = {
            "findings": lambda doc: doc.__setitem__("findings", 5),
            "rejected": lambda doc: doc.__setitem__("rejected", 5),
            "chains": lambda doc: doc.__setitem__("chains", 5),
            "chains[0].steps": lambda doc: doc["chains"][0].__setitem__("steps", 5),
        }
        for name, mutate in mutations.items():
            with self.subTest(container=name):
                doc = load_valid()
                mutate(doc)
                code, out = validate_doc(doc)
                self.assertEqual(code, 1, out)
                self.assertNotIn("Traceback", out)
                self.assertIn("expected type", out)

    def test_findings_wrong_type_does_not_fabricate_dangling_chain_step(self):
        # Finding 2: a findings[] replaced by a string is iterable, so it
        # doesn't crash -- but the old code silently built an empty
        # finding_ids set from it and then reported the fixture's
        # genuinely-valid chain step as a dangling reference: a false
        # positive against untouched, correct data. cross_checks must
        # leave the malformed findings[] to walk() and skip the dangling
        # check entirely rather than guess from a hollowed-out id set.
        doc = load_valid()
        doc["findings"] = "ab"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertNotIn("dangling finding id", out)

    def test_duplicate_of_resolves_against_rejected(self):
        # Finding 3: dedup (s7) runs before adversarial verification /
        # fact-check (s6/s10). A finding can be collapsed as a duplicate at
        # dedup time and its canonical twin subsequently rejected at
        # verification time, so duplicate_of legitimately targets an id
        # that now lives in rejected[], not findings[]. That must resolve,
        # not be reported as dangling.
        doc = load_valid()
        canonical_id = doc["rejected"][0]["id"]
        doc["rejected"].append({
            "id": "1111222233334444",
            "title": "Duplicate of another rejected finding",
            "file": "app/routes.py",
            "line_start": 10,
            "reason_code": "DUPLICATE_OF",
            "reason": "Same root cause as the canonical rejected finding.",
            "rejected_at_stage": "s6",
            "duplicate_of": canonical_id,
            "cvss_vector": None,
        })
        code, out = validate_doc(doc)
        self.assertEqual(code, 0, out)

    def test_duplicate_of_self_reference_rejected(self):
        # Finding 3: a rejection whose duplicate_of equals its own id is
        # nonsense -- without an explicit check it would silently pass,
        # since an id trivially resolves against the set that contains
        # itself.
        doc = load_valid()
        doc["rejected"][0]["reason_code"] = "DUPLICATE_OF"
        doc["rejected"][0]["duplicate_of"] = doc["rejected"][0]["id"]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("own id", out)


class TestSchema11(unittest.TestCase):
    def test_schema_version_1_0_rejected(self):
        doc = load_valid()
        doc["schema_version"] = "1.0"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("unknown schema_version", out)

    def test_missing_apparently_fixed_rejected(self):
        doc = load_valid()
        del doc["run"]["apparently_fixed"]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("apparently_fixed", out)

    def test_bad_sha_in_cited_file_hashes_rejected(self):
        doc = load_valid()
        doc["findings"][0]["cited_file_hashes"][0]["sha256"] = "nothex"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("does not match pattern", out)

    def test_cited_file_hashes_must_include_file(self):
        doc = load_valid()
        doc["findings"][0]["cited_file_hashes"] = [{"path": "other.py", "sha256": "0" * 64}]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("does not include file", out)

    def test_empty_cited_file_hashes_rejected(self):
        doc = load_valid()
        doc["findings"][0]["cited_file_hashes"] = []
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("does not include file", out)

    def test_missing_s10_skipped_rejected(self):
        doc = load_valid()
        del doc["coverage"]["stage_counts"]["s10_skipped_unchanged"]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("s10_skipped_unchanged", out)

    def test_missing_sink_symbol_rejected(self):
        doc = load_valid()
        doc["findings"][0].pop("sink_symbol", None)
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("missing required property 'sink_symbol'", out)

    def test_empty_sink_symbol_rejected(self):
        doc = load_valid()
        doc["findings"][0]["sink_symbol"] = ""
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("/findings/0/sink_symbol: '' is shorter than minLength 1", out)

    def test_id_must_recompute_from_its_inputs(self):
        doc = load_valid()
        doc["findings"][0]["sink_symbol"] = "other_function"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("/findings/0/id: ", out)
        self.assertIn("does not recompute", out)
        # a collision suffix is stripped before comparing
        doc = load_valid()
        doc["findings"][0]["id"] += "-2"
        doc["chains"][0]["steps"] = [doc["findings"][0]["id"]]
        code, out = validate_doc(doc)
        self.assertEqual(code, 0, out)

    def test_id_recompute_malformed_never_raises(self):
        mutations = {
            "symbol_int": lambda doc: doc["findings"][0].__setitem__("sink_symbol", 5),
            "symbol_null": lambda doc: doc["findings"][0].__setitem__("sink_symbol", None),
            "symbol_list": lambda doc: doc["findings"][0].__setitem__("sink_symbol", ["a"]),
            "cwe_int": lambda doc: doc["findings"][0].__setitem__("cwe", 5),
            "file_surrogate": lambda doc: doc["findings"][0].__setitem__("file", "\ud800"),
            "symbol_surrogate": lambda doc: doc["findings"][0].__setitem__("sink_symbol", "\ud800"),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                doc = load_valid()
                mutate(doc)
                code, out = validate_doc(doc)
                self.assertEqual(code, 1, out)
                self.assertNotIn("Traceback", out)

    def test_non_ascii_path_on_narrow_stdout_no_traceback(self):
        doc = load_valid()
        name = "sub/%s.py" % chr(0x6587)  # CJK: does not fit in cp1252
        doc["findings"][0]["file"] = name
        narrow = dict(os.environ, PYTHONIOENCODING="cp1252")  # a narrow stdout, as on a Windows pipe
        code, out = validate_doc(doc, env=narrow)
        self.assertNotIn("Traceback", out)
        self.assertEqual(code, 1, out)
        self.assertIn("cited_file_hashes does not include file %r" % name, out)
        self.assertIn("does not recompute", out)  # the violation after it is still printed

    def test_cited_file_hashes_malformed_never_raises(self):
        # Pins each isinstance guard in the cited_file_hashes cross-check: none may raise.
        mutations = {
            "cited_null": lambda doc: doc["findings"][0].__setitem__("cited_file_hashes", None),
            "cited_str": lambda doc: doc["findings"][0].__setitem__("cited_file_hashes", "s"),
            "cited_int": lambda doc: doc["findings"][0].__setitem__("cited_file_hashes", 5),
            "cited_dict": lambda doc: doc["findings"][0].__setitem__("cited_file_hashes", {}),
            "entry_int": lambda doc: doc["findings"][0].__setitem__("cited_file_hashes", [5]),
            "entry_null": lambda doc: doc["findings"][0].__setitem__("cited_file_hashes", [None]),
            "entry_without_path": lambda doc: doc["findings"][0].__setitem__(
                "cited_file_hashes", [{"sha256": "0" * 64}]
            ),
            "file_deleted": lambda doc: doc["findings"][0].__delitem__("file"),
            "finding_is_str": lambda doc: doc["findings"].__setitem__(0, "str"),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                doc = load_valid()
                mutate(doc)
                code, out = validate_doc(doc)
                self.assertEqual(code, 1, out)
                self.assertNotIn("Traceback", out)


VALID12 = os.path.join(HERE, "fixtures", "valid-1.2.json")
EVIDENCE = os.path.join(HERE, "fixtures", "vulnerable-app", "security-scan")


def load_valid12():
    with open(VALID12, encoding="utf-8") as fh:
        return json.load(fh)


class TestSchema12(unittest.TestCase):
    def test_valid_12_fixture_accepted(self):
        code, out = validate_path(VALID12)
        self.assertEqual(code, 0, out)

    def test_committed_11_evidence_still_valid(self):
        names = [n for n in sorted(os.listdir(EVIDENCE)) if n.endswith("_findings.json")]
        self.assertTrue(names)
        for name in names:
            with self.subTest(name=name):
                code, out = validate_path(os.path.join(EVIDENCE, name))
                self.assertEqual(code, 0, out)

    def test_bad_commit_rejected(self):
        for bad in ("abc", "A" * 40):
            with self.subTest(commit=bad):
                doc = load_valid12()
                doc["findings"][1]["commit"] = bad
                code, out = validate_doc(doc)
                self.assertEqual(code, 1, out)
                self.assertIn("does not match pattern", out)

    def test_commit_needs_secret_hash8(self):
        doc = load_valid12()
        del doc["findings"][1]["secret_hash8"]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("secret_hash8", out)

    def test_unknown_fix_check_verdict_rejected(self):
        doc = load_valid12()
        doc["findings"][0]["fix_check"]["verdict"] = "maybe"
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("not in", out)

    def test_missing_fixed_rejected_in_12(self):
        doc = load_valid12()
        del doc["run"]["fixed"]
        code, out = validate_doc(doc)
        self.assertEqual(code, 1, out)
        self.assertIn("fixed", out)

    def test_fixed_items_carry_id_title_reason(self):
        self.assertEqual(validate_doc(load_valid12())[0], 0)
        good = {"id": "0123456789abcdef", "title": "t", "reason": "r"}
        for bad in ("0123456789abcdef", dict(good, id="nope"), {"id": good["id"], "title": "t"},
                    dict(good, extra=1), dict(good, reason=3)):
            with self.subTest(bad=bad):
                doc = load_valid12()
                doc["run"]["fixed"] = [bad]
                code, out = validate_doc(doc)
                self.assertEqual(code, 1, out)
                self.assertIn("/run/fixed/0", out)

    def test_missing_coverage_totals_rejected_in_12(self):
        for key in ("deep_dived_total", "attack_surface_total"):
            with self.subTest(key=key):
                doc = load_valid12()
                del doc["coverage"][key]
                code, out = validate_doc(doc)
                self.assertEqual(code, 1, out)
                self.assertIn(key, out)

    def test_incremental_mode_accepted(self):
        doc = load_valid12()
        doc["run"]["mode"] = "incremental"
        code, out = validate_doc(doc)
        self.assertEqual(code, 0, out)

    def test_11_document_needs_no_new_fields(self):
        code, out = validate_path(VALID)
        self.assertEqual(code, 0, out)

    def test_rejected_settlement_evidence(self):
        evidence = {"sink_ref": "tests/fixtures/conf.py:3",
                    "cited_file_hashes": [{"path": "tests/fixtures/conf.py", "sha256": "0" * 64}]}
        doc = load_valid12()
        doc["rejected"][0].update(evidence)
        code, out = validate_doc(doc)
        self.assertEqual(code, 0, out)
        for key, bad in (("sink_ref", "conf.py"), ("cited_file_hashes", [{"path": "x", "sha256": "0"}])):
            with self.subTest(key=key):
                doc = load_valid12()
                doc["rejected"][0].update(evidence, **{key: bad})
                code, out = validate_doc(doc)
                self.assertEqual(code, 1, out)

if __name__ == "__main__":
    unittest.main()

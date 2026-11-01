#!/usr/bin/env python3
"""Mutation check. Each mutant changes one spot in layers.py inside a throwaway copy of the repo
under .mutants/. The two test files then run on the copy. A mutant is killed when any test file
exits non-zero. A spot that is not found exactly once, or a mutant that does not compile, counts
as not killed. Copies are left in place."""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = ["test_layers.py", "test_hostile.py"]
L = "layers.py"

MUTANTS = [
    ("rate_limit_boundary_off_by_one", "    if rpm > cap:", "    if rpm >= cap:"),
    ("rate_limit_zero_accepted", "    if rpm <= 0:", "    if False:"),
    ("tls_floor_lowered_to_1_1", 'KNOWN_TLS[minv] < KNOWN_TLS["1.2"]', 'KNOWN_TLS[minv] < KNOWN_TLS["1.1"]'),
    ("rc4_not_banned", "RC4|3DES|", "3DES|"),
    ("cipher_match_case_sensitive", "BANNED_CIPHER.search(s.upper())", "BANNED_CIPHER.search(s)"),
    ("open_schema_accepted", '    if schema.get("additionalProperties") is not False:', "    if False:"),
    ("non_post_routes_checked", '        if method.upper() != "POST":', "        if False:"),
    ("normalization_not_enforced", '    if norm != "NFKC":', "    if False:"),
    ("quarantine_not_enforced", "            if not quarantined:", "            if False:"),
    ("benign_only_corpus_accepted", "    if flagged == 0:", "    if False:"),
    ("mixed_script_needs_three", "for c in word if c.isalpha()}) > 1:", "for c in word if c.isalpha()}) > 2:"),
    ("nfkc_swapped_for_nfc", 'unicodedata.normalize("NFKC", text)', 'unicodedata.normalize("NFC", text)'),
    ("zero_width_class_wrong", 'unicodedata.category(c) == "Cf"', 'unicodedata.category(c) == "Cc"'),
    ("token_ttl_boundary_off_by_one", "    if ttl <= 0 or ttl > ttl_cap:", "    if ttl <= 0 or ttl >= ttl_cap:"),
    ("idle_longer_than_ttl_accepted", "        elif idle > ttl:", "        elif False:"),
    ("session_fixation_accepted", "    if a == b:", "    if False:"),
    ("rotate_flag_ignored", "    if not flag:", "    if False:"),
    ("mtls_service_gap_ignored", "    missing = sorted(set(m.services) - services)", "    missing = []"),
    ("undeclared_listener_ignored", "    if got - want:", "    if False:"),
    ("port_8080_not_plaintext", "(80, 8080)", "(80,)"),
    ("slash_zero_source_accepted", "        if net.prefixlen == 0:", "        if False:"),
    ("egress_default_ignored", '    if default != "deny":', "    if False:"),
    ("shared_subnet_accepted", "        elif sub in seen:", "        elif False:"),
    ("stale_boundary_off_by_one", "        if age > max_age:", "        if age >= max_age:"),
    ("future_date_accepted", '        if age < 0:\n            raise Refuse("%s is dated after as_of" % where)',
     '        if False:\n            raise Refuse("%s is dated after as_of" % where)'),
    ("attestation_cap_ignored", "        if mx <= 0 or mx > cap:", "        if False:"),
    ("log_stale_boundary_off_by_one", "    if age > limit:", "    if age >= limit:"),
    ("duplicate_serials_accepted", "    if len(vals) != len(set(vals)):", "    if False:"),
    ("zero_request_receipt_accepted", "    if seen <= 0:", "    if False:"),
    ("gate_bypass_ignored", "    if gated < seen:", "    if False:"),
    ("empty_layer_not_refused", "    if not comps:", "    if False:"),
    ("traversal_name_accepted", "name != os.path.basename(name) or ", ""),
    ("duplicate_keys_accepted", "    if len(keys) != len(set(keys)):", "    if False:"),
    ("nan_accepted", ", parse_constant=_const", ""),
    ("bool_counts_as_int", "    if isinstance(v, bool) and bool not in types:", "    if False:"),
    ("hash_not_computed", "self.hashes[name] = hashlib.sha256(data).hexdigest()", 'self.hashes[name] = "0" * 64'),
    ("fail_outranks_refuse", 'overall = "REFUSE" if "REFUSE" in allr else "FAIL" if "FAIL" in allr else "PASS"',
     'overall = "FAIL" if "FAIL" in allr else "REFUSE" if "REFUSE" in allr else "PASS"'),
    ("refuse_exits_zero", '"exit_code": 0 if overall == "PASS" else 1', '"exit_code": 0 if overall != "FAIL" else 1'),
    ("bad_input_exits_one", "        return 2\n    print(render(report))", "        return 1\n    print(render(report))"),
]


def run_tests(root):
    codes = []
    for t in TESTS:
        r = subprocess.run([sys.executable, os.path.join(root, "tests", t)], cwd=root,
                           capture_output=True, text=True)
        codes.append(r.returncode)
    return codes


def make_copy(base):
    root = tempfile.mkdtemp(dir=base)
    shutil.copytree(HERE, root, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns(".mutants", "__pycache__", ".git", ".pytest_cache"))
    return root


def main():
    base = os.path.join(HERE, ".mutants")
    os.makedirs(base, exist_ok=True)
    clean = run_tests(HERE)
    passing = sum(1 for c in clean if c == 0)
    print("control %d/%d test files pass unmodified" % (passing, len(TESTS)))
    if passing != len(TESTS):
        print("mutants: 0/%d killed" % len(MUTANTS))
        return 1
    with open(os.path.join(HERE, L), encoding="utf-8") as fh:
        source = fh.read()
    killed = 0
    for name, old, new in MUTANTS:
        if source.count(old) != 1:
            print("INVALID %s (spot found %d times)" % (name, source.count(old)))
            continue
        mutated = source.replace(old, new)
        try:
            compile(mutated, L, "exec")
        except SyntaxError:
            print("INVALID %s (does not compile)" % name)
            continue
        root = make_copy(base)
        with open(os.path.join(root, L), "w", encoding="utf-8") as fh:
            fh.write(mutated)
        if any(c != 0 for c in run_tests(root)):
            killed += 1
            print("RED %s" % name)
        else:
            print("SURVIVED %s" % name)
    print("mutants: %d/%d killed" % (killed, len(MUTANTS)))
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())

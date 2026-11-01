#!/usr/bin/env python3
"""Run layers.py over every case and compare with expected.json. Last line: cases: N/N match."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "cases")
sys.path.insert(0, HERE)
import layers  # noqa: E402

LETTER = {"PASS": "P", "FAIL": "F", "REFUSE": "R"}


def code_of(report):
    """Seven groups of three letters, L7 first."""
    groups = []
    for layer in layers.LAYERS:
        groups.append("".join(LETTER[r["result"]] for r in report["results"] if r["layer"] == layer))
    return " ".join(groups)


def run_case(name):
    """Return (expected_text, got_text). A crash becomes a got_text that cannot match."""
    folder = os.path.join(CASES, name)
    try:
        with open(os.path.join(folder, "expected.json"), encoding="utf-8") as fh:
            exp = json.load(fh)
        want = "%s exit=%d" % (exp["codes"], exp["exit"])
    except (OSError, ValueError, KeyError):
        return "unreadable expected.json", "ERROR"
    try:
        report = layers.run(os.path.join(folder, "manifest.json"), os.path.join(folder, "evidence"))
        got = "%s exit=%d" % (code_of(report), report["exit_code"])
    except layers.BadInput:
        got = "BAD INPUT exit=2"
    except Exception as exc:  # a crash is a mismatch, never a pass
        got = "ERROR " + type(exc).__name__
    return want, got


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args:
        print("usage: python3 evaluate.py   (takes no arguments)", file=sys.stderr)
        return 0 if args in (["-h"], ["--help"]) else 2
    names = sorted(n for n in os.listdir(CASES) if os.path.isdir(os.path.join(CASES, n)))
    rows, matched = [], 0
    print("| case | expected | got | match |")
    print("|---|---|---|---|")
    for n in names:
        want, got = run_case(n)
        ok = want == got
        matched += ok
        rows.append({"case": n, "expected": want, "got": got, "match": ok})
        print("| %s | %s | %s | %s |" % (n, want, got, "yes" if ok else "NO"))
    with open(os.path.join(HERE, "PROOF.json"), "w", encoding="utf-8") as fh:
        json.dump({"matched": matched, "total": len(names), "cases": rows}, fh, indent=2)
        fh.write("\n")
    print()
    print("cases: %d/%d match" % (matched, len(names)))
    return 0 if names and matched == len(names) else 1


if __name__ == "__main__":
    sys.exit(main())

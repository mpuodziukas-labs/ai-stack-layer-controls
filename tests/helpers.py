"""Shared test helpers. Paths resolve from this file, so a copy of the repo tests itself."""
import json
import os
import shutil
import sys
import tempfile
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
CASES = os.path.join(ROOT, "cases")
LAYERS_PY = os.path.join(ROOT, "layers.py")
import layers  # noqa: E402


def workdir():
    base = os.path.join(ROOT, ".mutants", "work")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def fresh_copy(case="all_pass"):
    dest = workdir()
    shutil.copytree(os.path.join(CASES, case), dest, dirs_exist_ok=True)
    return dest


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save(path, value):
    with open(path, "w", encoding="utf-8") as fh:
        if isinstance(value, str):
            fh.write(value)
        else:
            json.dump(value, fh, indent=2, sort_keys=True)


def run_dir(d):
    return layers.run(os.path.join(d, "manifest.json"), os.path.join(d, "evidence"))


def probe(cid, fname=None, fn=None, man=None, case="all_pass"):
    """Copy a case, edit one evidence file with fn(obj) (return a str to write raw text) and the
    manifest with man(m), run, and return (result, detail) of check cid."""
    d = fresh_copy(case)
    if fname is not None:
        path = os.path.join(d, "evidence", fname)
        obj = load(path)
        out = fn(obj)
        save(path, out if isinstance(out, str) else obj)
    if man is not None:
        mp = os.path.join(d, "manifest.json")
        m = load(mp)
        man(m)
        save(mp, m)
    rep = run_dir(d)
    r = [x for x in rep["results"] if x["id"] == cid][0]
    return r["result"], r["detail"]


def run_all(namespace):
    names = [n for n, f in namespace.items() if n.startswith("test_") and callable(f)]
    passed = 0
    for n in names:
        try:
            namespace[n]()
            passed += 1
        except Exception:
            print("FAIL " + n)
            traceback.print_exc()
    print("%d/%d tests passed" % (passed, len(names)))
    sys.exit(0 if passed == len(names) else 1)

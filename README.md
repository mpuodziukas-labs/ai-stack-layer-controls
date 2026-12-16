# ai-stack-layer-controls

Shows: an AI system's controls can be checked layer by layer, L7 application down to L1 physical, from recorded evidence alone. The checker refuses when evidence is missing, stale or malformed, and fails when evidence contradicts a control. It does not pin evidence hashes: edited evidence that still meets a check passes. Run it in 60s: `python3 evaluate.py`

<!-- if-then:begin sha=8dfba58b -->
Fails an AI stack layer when its recorded exports contradict a control check.

| if | then | expect |
|---|---|---|
| you want to see the bundled planted case l7_fail_bypass_noauth_nolimit fail layer L7 | run `bash scripts/planted-demo.sh` | exit 1, last lines below |

```text
| L2-03 | GOVERN 6.1, MEASURE 2.7 | none | SA-9, CA-7 | Article 15 |
| L1-01 | GOVERN 6.1, MEASURE 2.7 | none | PE-2, PE-3, SA-9 | Article 15 |
| L1-02 | GOVERN 6.1, MEASURE 2.7 | none | PE-3, PE-6 | Article 15 |
| L1-03 | MEASURE 2.7, MAP 1.1 | none | CM-8 | Article 15 |
overall: FAIL
```

| caught | limit |
|---|---|
| 3 L7 checks FAIL (some requests bypassed the gates; authentication not required; no rate limit configured); the other 18 checks PASS | Reads recorded exports, not a live system, and does not pin evidence hashes, so edited evidence that still meets a check passes. |

Exit 1 here is the gate holding this repo's own planted cases. It does not grade any other result.
<!-- if-then:end -->

Requirements: Python 3, pytest.

An offline control-evidence checker for an AI system's whole stack, organized by OSI layer from L7 (application) down to L1 (physical). You give it a manifest that names the components and the recorded evidence exports for each one. It prints a status per layer, a per-check table and a crosswalk to common frameworks. An optional JSON report holds the sha256 of every file it read.

All data in this repository is synthetic. The tool uses no network and never reads the clock: the manifest carries an `as_of` date. Only the Python standard library is needed (Python 3.9 or later).

## Honesty

The cases are synthetic and were written for this repository. No language model runs in the loop: the checker and the evaluation script import only the Python standard library. The checks and the cases were written together. So the case count that evaluate.py prints is a consistency check, not a claim that the checks generalize. Names, tokens and identifiers in the fixtures are test fixtures, not secrets. Nothing here was run against production data.

## Quickstart

```sh
make test
```

`make selftest` runs the planted-bug check: each planted bug must make the tests fail.

## Limitations

This is engineering evidence, not legal advice. No certification is claimed. A PASS means the recorded export meets the check, nothing more: the tool does not test a live system. The framework mappings are the author's reading, not an auditor's opinion. SP 800-53 Rev 5 ids are control ids only; text not verified from primary source in this repo. `SOURCES.md` lists what was fetched and what was not.

## Run

```
python3 layers.py cases/all_pass/manifest.json cases/all_pass/evidence --json report.json
```

Exit codes: 0 every check passes, 1 any check fails or refuses, 2 the manifest, the evidence directory or the arguments cannot be used.

## Fail closed

Three results exist: PASS, FAIL and REFUSE. REFUSE means the evidence cannot support a verdict, and it is never treated as a pass:

- a layer with no declared component (zero evidence);
- a manifest component whose evidence file is missing;
- an unparseable export, duplicate JSON keys, NaN, or a field of the wrong type;
- a record older than its allowed age, or dated after `as_of`;
- an evidence file name that is not a plain file name (no paths, no `..`).

The overall result is REFUSE if any check refuses, otherwise FAIL if any fails.

## Checks

Three per layer, 21 in all.

| layer | checks |
|---|---|
| L7 application | prompt and output gates ran on every inference request; authentication required; rate limit at or below the declared cap |
| L6 presentation | TLS 1.2 or later with no banned cipher suite; closed JSON schema on every POST route; hostile-text corpus is NFKC-normalised and the flagged samples are quarantined |
| L5 session | token and idle lifetimes within bounds; session token rotates at login; mTLS with client verification on declared services |
| L4 transport | listening ports equal the declared set; no external plaintext port; TLS termination declared and the health check on its own port |
| L3 network | no open inbound to the inference tier; egress deny by default with a private provider endpoint; one subnet per tier |
| L2 data link | VLAN separation per tier; GPU port security; evidence within its age bound (provider attestation or switch export) |
| L1 physical | hosting record with attestation or access log; physical evidence current; GPU hosts inventoried with unique serials |

## Crosswalk

Each check maps to NIST AI RMF, OWASP Top 10 for LLM Applications 2025 and NIST SP 800-53 Rev 5 control ids. It also maps to EU AI Act Article 15 and ISO/IEC 42001. The ISO entry is marked as not verified from public text. Every run prints the table, and the JSON report includes it.

## Prove it

```
bash run.sh
```

This runs three steps. `evaluate.py` compares 25 synthetic cases (at least one pass, one fail and one refuse for each layer) against expected results written by hand. The tests run next. Last, `mutants.py` changes the checker one spot at a time and requires the tests to fail each time. A good run ends with `cases: 25/25 match` from the first step and `mutants: 39/39 killed` from the last. `PROOF.json` records the case result.

The last line of the first step:

<!-- results:start -->
```text
cases: 25/25 match
```
<!-- results:end -->

## Layout

- `layers.py` the checker and CLI
- `cases/` 25 synthetic cases, each with `manifest.json`, `evidence/` and `expected.json`
- `evaluate.py`, `tests/`, `mutants.py`, `run.sh` the proof
- `make_cases.py` regenerates the cases (refuses to overwrite)
- `SOURCES.md` framework ids and what was verified; `INSPO.md` prior art and what this adds

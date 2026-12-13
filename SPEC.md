# Spec

Goal: check an AI system's controls layer by layer, L7 application down to L1 physical, from recorded evidence alone, offline. The checker passes a layer, fails it when evidence contradicts a control, and refuses when evidence is missing, stale or malformed.

Inputs: a manifest naming components and their evidence exports; 25 synthetic cases under `cases/` with hand-written expected results. No network, and the clock is never read: the manifest carries an `as_of` date.

Outputs: a status per layer, a per-check table and a crosswalk to common frameworks; for the evaluator, `cases: N/N match`; for the mutation pass, `mutants: K/K killed`. Exit codes: 0 every check passes, 1 any check fails or refuses, 2 unusable manifest, evidence directory or arguments.

Invariants: every case matches its expected result, and each planted fault in `layers.py` turns the tests red.

Limits: evidence hashes are not pinned, so edited evidence that still meets a check passes. All data is synthetic. See the README Limitations section.

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | each of the 25 cases gives its expected result |
| test suite | `make test` | the evaluator and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each planted fault in `layers.py` is caught, exit 0 only when all are killed |
| results block | `make check` | the README results block equals what `report.py` prints from the code |

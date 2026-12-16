# Controls

This is a control template, not an operating control. Each row names a NIST control this repo supports and the command that shows it. "Supports" means the repo is evidence toward the control. It does not mean that any system has put the control in place or that the control works there.

<!-- controls:begin sha=c9b55eb6 -->
| framework | control | control title | what this repo does | proving command |
|---|---|---|---|---|
| NIST SP 800-53 Rev 5 | CA-2 | Control Assessments | Checks layer controls from recorded exports and returns PASS, FAIL or REFUSE for each case. | `python3 evaluate.py` |
| NIST AI RMF 1.0 | MEASURE 2.7 | AI systems evaluated for trustworthy characteristics | Evaluates the security of an AI stack layer by layer from recorded evidence. | `python3 evaluate.py` |
| NIST SP 800-53 Rev 5 | SA-11 | Developer Testing and Evaluation | Plants faults in the layer checker and requires the tests to fail. | `make mutants` |
| NIST SSDF (SP 800-218) | PW.8 | Test Executable Code to Identify Vulnerabilities | Runs the evaluator and the pytest suite on the working tree and in a fresh clone. | `make test` |
<!-- controls:end -->

The OSCAL file [controls/assessment-results.json](controls/assessment-results.json) also holds the 3 SP 800-53 and AI RMF rows. The receipts-to-oscal tool wrote it in OSCAL 1.1.x from one run of each command. It leaves out the CSF 2.0, SSDF and AI 600-1 rows, because the tool reads only SP 800-53 and AI RMF ids. A script writes this page. To change it, edit the row source and rebuild.

# Verifying this repository

Purpose: Show that a checker reads recorded control evidence for an AI system's whole stack, one OSI layer at a time from L7 down to L1, and fails closed (REFUSE, exit 1) on missing, stale or unparseable evidence, on a layer with no evidence, and on a manifest component with no matching evidence file.

Verify: `bash run.sh`

Pass condition: exit code 0 and this exact output line (leading spaces ignored): `mutants: 39/39 killed`

Scope: synthetic data, offline, standard library only at run time (the test step needs pytest), under 60 seconds.

Limitations: Engineering evidence, not legal advice, no certification claimed. A PASS means the recorded export meets the check, nothing more. Framework mappings are the author's reading, not an auditor's opinion. SP 800-53 Rev 5 ids are control ids only; text not verified from primary source in this repo.

Anything else = not verified.

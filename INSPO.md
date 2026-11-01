# Prior art

Star counts come from the GitHub repository search API, fetched on 2026-11-01. Descriptions are paraphrased from each repository's own one-line description and say what the project is known for, not a review of its code. No code was read or copied.

| repo | stars | known for |
|---|---|---|
| aquasecurity/trivy | 38,886 | finding vulnerabilities, misconfigurations, secrets and SBOMs in containers, Kubernetes, code and clouds |
| promptfoo/promptfoo | 26,685 | testing prompts, agents and RAG; red teaming for AI |
| CISOfy/lynis | 16,605 | security auditing of Linux, macOS and UNIX hosts for compliance and hardening |
| prowler-cloud/prowler | 15,149 | open-source cloud security and compliance checks |
| open-policy-agent/opa | 12,421 | general-purpose policy engine |
| NVIDIA/garak | 9,818 | LLM vulnerability scanner |
| bridgecrewio/checkov | 9,125 | build-time misconfiguration scanning of infrastructure as code |
| aquasecurity/kube-bench | 8,246 | checking Kubernetes against the CIS Kubernetes Benchmark |
| nccgroup/ScoutSuite | 7,869 | multi-cloud security auditing |
| cloud-custodian/cloud-custodian | 6,099 | YAML rules engine for cloud security and governance |
| microsoft/PyRIT | 4,720 | identifying risks in generative AI systems |
| inspec/inspec | 3,097 | auditing and testing framework |
| ComplianceAsCode/content | 2,832 | security automation content in SCAP, Bash and Ansible |
| OpenSCAP/openscap | 1,838 | SCAP 1.2 toolkit |
| usnistgov/OSCAL | 965 | Open Security Controls Assessment Language |

## What this repository adds

- AI-stack scope by OSI layer. One manifest names the components of an AI system from the application (L7) down to the physical host (L1), and one run reports a status per layer. The projects above are each scoped to a platform, a cloud, a cluster, a host or the model; none of their descriptions says the unit of report is an AI system's whole stack.
- Layer-complete refusal. A layer with no declared component, a component with no matching evidence file, a stale record, an unparseable export or a wrong-typed field is REFUSE, not PASS. The overall result is REFUSE if any check refuses.
- Evidence hashes. The JSON report carries the sha256 of the manifest and of every evidence file that was read.
- Crosswalk. Each check maps to NIST AI RMF, OWASP LLM 2025, SP 800-53 Rev 5 ids, EU AI Act Article 15 and ISO/IEC 42001, with the sources and the unverified parts stated in SOURCES.md.
- Mutation-tested. Hand-written one-line changes to the checker must each make the tests fail; the count is printed by `mutants.py`.

## What it lacks compared with them

Live collection from real systems, hundreds of platform checks, a policy language, and production use. This is a small offline core that checks recorded synthetic exports, not a scanner.

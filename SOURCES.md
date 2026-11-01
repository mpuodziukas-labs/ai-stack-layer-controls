# Sources

Every framework identifier used in this repository, with the page fetched and the line quoted. Fetched on 2026-11-01. Fetched text was treated as data. The fetch tool returns short extracts, so each quote below is as returned, except one punctuation change noted under MEASURE 2.7. The mapping of each check to these identifiers is the author's reading, not an auditor's opinion.

## NIST AI RMF (AI 100-1) Playbook

GOVERN 1.1. URL: https://airc.nist.gov/airmf-resources/playbook/govern/
- "Legal and regulatory requirements involving AI are understood, managed, and documented."

GOVERN 6.1. URL: https://airc.nist.gov/airmf-resources/playbook/govern/
- "Policies and procedures are in place that address AI risks associated with third-party entities, including risks of infringement of a third party's intellectual property or other rights."

MAP 1.1. URL: https://airc.nist.gov/airmf-resources/playbook/map/
- "Intended purpose, potentially beneficial uses, context-specific laws, norms and expectations, and prospective settings in which the AI system will be deployed are understood and documented."

MANAGE 2.2. URL: https://airc.nist.gov/airmf-resources/playbook/manage/
- "Mechanisms are in place and applied to sustain the value of deployed AI systems."

MEASURE 2.7. URL: https://airc.nist.gov/airmf-resources/playbook/measure/
- "AI system security and resilience, as identified in the MAP function, are evaluated and documented." The page uses a dash where this quote uses commas; the words are otherwise as returned.

## OWASP Top 10 for LLM Applications 2025

LLM01:2025 Prompt Injection. URL: https://genai.owasp.org/llmrisk/llm01-prompt-injection/
- "A Prompt Injection Vulnerability occurs when user prompts alter the LLM's behavior or output in unintended ways."

LLM02:2025 Sensitive Information Disclosure. URL: https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/
- "Implement data sanitization to prevent user data from entering the training model"
- "Limit access to sensitive data based on the principle of least privilege"

LLM10:2025 Unbounded Consumption. URL: https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/
- "Unbounded Consumption occurs when a Large Language Model (LLM) application allows users to conduct excessive and uncontrolled inferences, leading to risks such as denial of service (DoS), economic losses, model theft, and service degradation."

## NIST SP 800-53 Rev. 5

Control ids only; text not verified from primary source in this repo. Ids used: AC-3, AC-4, AC-12, CA-7, CM-7, CM-8, IA-2, IA-3, PE-2, PE-3, PE-6, SA-9, SC-5, SC-7, SC-8, SC-13, SC-23, SI-10, SI-15. No control text is quoted or paraphrased here.

## EU AI Act, Regulation (EU) 2024/1689

Article 15, cited by article number only; primary text not fetched in this repo. https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng returned an empty page on every attempt, so nothing is quoted.

## ISO/IEC 42001

ISO/IEC 42001 (clause not verified from public text). The iso.org page returned HTTP 403. No clause or control is quoted or claimed.

## Other standards named in checks

TLS version names (SSLv3, 1.0 to 1.3) and the cipher family names RC4, 3DES, DES, NULL and EXPORT are used as plain strings in an allowlist. No RFC text was fetched for them in this repo.

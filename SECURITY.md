# Security policy: United Valuta AI Defense

This code is **tested internally (automated red-team corpus) and has not had an independent audit.** It is not
certified and does not claim to stop every AI-enabled attack.

## Report a vulnerability
- Contact: **security@unitedvaluta.com**. Please do not open a public issue for vulnerabilities.
- Include: affected version/commit, steps or a minimal proof of concept, and impact.
- We agree a disclosure date with you: at most 90 days after your report, earlier once a fix is out.
- Bypasses of the prompt-injection or tool-safety defences are in scope. Please send the smallest input that shows the bypass.

## Response targets
Targets, not a contractual service level. Times run from receipt of your report.

| Step | Target |
|---|---|
| Acknowledge | ≤ 72 hours |
| Triage and severity (CVSS v4.0) | ≤ 7 days |
| Fix or mitigation, critical / high | ≤ 30 / 60 days |
| Fix or mitigation, medium / low | ≤ 90 days or the next release |
| Advisory (GitHub Security Advisory, CVE where applicable) | with the fix |

## Out of scope
- Attacks that need the non-public production pattern sets or thresholds (those are not part of this repository).
- Social engineering of United Valuta staff, physical attacks, denial of service against United Valuta services.
- Testing against systems you do not own or are not authorised to test.

## Supported versions
| Version | Supported |
|---|---|
| 0.x (preview) | latest release only |

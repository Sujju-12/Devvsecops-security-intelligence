# DevSecOps Security Intelligence

A practical knowledge base for CVE research, real-world cyberattack analysis, cloud and Kubernetes security, DevSecOps tools, automation, incident response and post-quantum cryptography.

## Repository structure

```text
devsecops-security-intelligence/
├── README.md
├── 01-cve-analysis/
│   ├── critical-cves/
│   ├── container-vulnerabilities/
│   ├── kubernetes-vulnerabilities/
│   ├── linux-vulnerabilities/
│   └── aws-vulnerabilities/
├── 02-real-world-cyber-attacks/
│   ├── ransomware/
│   ├── supply-chain-attacks/
│   ├── cloud-breaches/
│   └── data-breaches/
├── 03-cloud-security/
│   ├── aws-iam/
│   ├── network-security/
│   ├── encryption/
│   └── secrets-management/
├── 04-kubernetes-security/
│   ├── rbac/
│   ├── pod-security/
│   ├── network-policies/
│   └── admission-control/
├── 05-devsecops-tools/
│   ├── trivy/
│   ├── sonarqube/
│   ├── checkov/
│   ├── snyk/
│   └── zap/
├── 06-security-automation/
│   ├── python/
│   ├── terraform/
│   ├── jenkins/
│   └── github-actions/
├── 07-incident-response/
│   ├── detection/
│   ├── investigation/
│   ├── containment/
│   └── recovery/
├── 08-post-quantum-cryptography/
├── 09-hands-on-security-labs/
└── 10-devsecops-interview-preparation/
```

Each topic folder contains a short README describing its scope and documentation conventions. Dated research entries are stored beneath the relevant category.

## Dated folder convention

Use the following format for each individual item:

```text
YYYY-MM-DD-short-topic-name/
└── README.md
```

Examples:

- **CVE analysis:** `2026-12-08-cve-2026-142748-nemesiis/` — use the vendor publication or advisory date and include the CVE ID.
- **Cyberattack:** `2026-12-09-nemesiis-iis-rce/` — use the first confirmed or vendor-reported exploitation date; record disclosure and report dates separately.
- **Security topic:** `2026-12-20-rsa-2048-quantum-readiness/` — use the date the notes were prepared or last materially reviewed.

Do not present an uncertain date as confirmed. State whether a date refers to first observed activity, disclosure, patch release or publication.

## Existing notes

- [NemesIIS — IIS / ASP.NET exploitation analysis (2026-12-09)](02-real-world-cyber-attacks/ransomware/2026/2026-12-09-nemesiis-iis-rce/README.md)
- [RSA-2048, quantum computing and post-quantum migration (2026-12-20)](08-post-quantum-cryptography/2026-12-20-rsa-2048-quantum-readiness/README.md)

## Standard documentation checklist

For each CVE or incident, document:

1. Executive summary and verified dates.
2. CVE identifiers, severity and affected versions where applicable.
3. Technical explanation and root cause.
4. Impact on Linux, containers, Kubernetes, cloud and applications where relevant.
5. Detection methods, tools, logs and indicators.
6. Remediation, patch validation and recovery.
7. DevOps, developer and security-team takeaways.
8. A safe, isolated hands-on lab when appropriate.
9. Interview questions and lessons learned.
10. Primary vendor, standards and research references.

## Research quality and safety

- Separate confirmed facts, vendor-reported observations, analysis and speculation.
- Prefer primary advisories, vendor incident reports and standards documents.
- Do not invent CVSS scores, affected versions, attack dates or indicators.
- Verify remediation against current vendor guidance before production changes.
- Keep private keys, credentials, tokens and sensitive incident data out of Git.
- Conduct hands-on security testing only in authorised, isolated environments.

**Purpose:** Build practical security knowledge that can be applied to production DevOps, cloud engineering, Kubernetes operations and DevSecOps interviews.

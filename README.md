# DevSecOps Security Intelligence

A practical, case-study-first notebook for learning how vulnerabilities become incidents and how DevOps teams prevent, detect and recover from them.

## Start here

For now, focus on these two complete reports. Each case study is kept in **one detailed README file** so you do not need separate overview, notes, lab and interview files.

1. [NemesIIS — IIS / ASP.NET RCE incident analysis](02-real-world-cyber-attacks/ransomware/2026/2026-12-09-nemesiis-iis-rce/README.md)  
   Understand the bug, how a crafted HTTP request reaches server-side code execution, the reported ransomware chain, organisational control gaps, and the DevOps prevention and response plan.

2. [RSA-2048 — Quantum threat and post-quantum readiness](08-post-quantum-cryptography/2026-12-20-rsa-2048-quantum-readiness/README.md)  
   Understand RSA, Shor's algorithm, Harvest Now Decrypt Later, NIST PQC standards, cryptographic inventory and a practical migration roadmap.

## How each future case study will be written

One folder per case, with one main file:

```text
category/
└── YYYY-MM-DD-short-case-name/
    └── README.md
```

Each report will focus on:
- What the bug or security weakness is.
- How an attacker exploits it (defensive, technically accurate explanation).
- What failed in the organisation's controls.
- What DevOps should implement to prevent and detect it.
- How to contain, recover and protect company data.
- Hands-on validation and interview questions where useful.

## Research rules

- Separate confirmed facts, vendor observations and analysis.
- Use official vendor advisories and standards for affected versions and remediation.
- Do not invent CVSS scores, indicators or exploitation dates.
- Do not publish secrets, private keys or customer incident data.
- Test security controls only in authorised environments.

**Learning approach:** Understand one real case deeply, translate it into production controls, then practise explaining the incident from a DevOps engineer's perspective.

# NemesIIS: Active Exploitation of Microsoft IIS / ASP.NET

> **Incident date (first observed exploitation):** 2026-12-09  
> **Public disclosure / patch date:** 2026-12-08  
> **Tracking:** CVE-2026-142748 (NemesIIS)  
> **Incident type:** Unauthenticated remote code execution (RCE), followed by post-exploitation activity and reported ransomware deployment  
> **Affected technology:** Microsoft IIS hosting ASP.NET applications on .NET Framework  
> **Audience:** DevOps, Platform Engineering, Windows Administration, Application Development, SOC and Incident Response

## 1. Executive summary

NemesIIS is the name used by security researchers for an actively exploited vulnerability affecting ASP.NET applications hosted on Microsoft Internet Information Services (IIS). The issue is tracked as **CVE-2026-142748** and enables unauthenticated remote code execution in affected configurations.

Microsoft released a fix on **December 8, 2026**. Security vendors reported exploitation beginning around **December 9, 2026**, followed by reconnaissance, deployment of additional tools, credential or secret discovery, persistence attempts and ransomware activity in some observed incidents.

**Date convention used in this repository:** the folder is named for the first observed exploitation date, not the vulnerability disclosure date or the date a report was published. Researchers may report different first-seen timestamps because their telemetry differs.

## 2. Incident facts

| Field | Details |
|---|---|
| Incident / campaign name | NemesIIS |
| CVE | CVE-2026-142748 |
| First exploitation reported | 2026-12-09 |
| Microsoft patch / disclosure | 2026-12-08 |
| Vulnerability class | Unauthenticated remote code execution |
| Technology | Microsoft IIS, ASP.NET, .NET Framework |
| Authentication required | No, according to vendor analysis |
| Observed follow-on activity | Reconnaissance, tooling, persistence, secret discovery and ransomware in reported cases |
| Confidence | Public vendor reporting; validate affected versions and exposure against Microsoft's advisory |

## 3. What happened?

Researchers reported attackers sending crafted HTTP requests to vulnerable ASP.NET applications hosted on IIS. The vulnerable request handling path could cause server-side code execution without a valid user login.

Once initial access was obtained, observed follow-on activity included:

- Host and network reconnaissance.
- Discovery of configuration files and ASP.NET machine-key material.
- Download or execution of additional tools.
- Attempts to establish remote access and persistence.
- Cryptomining activity in some cases.
- Ransomware deployment in some reported incidents.

Not every exposed or exploited server experienced every stage. Do not assume that all NemesIIS activity resulted in ransomware.

## 4. Timeline

| Date (UTC where reported) | Event |
|---|---|
| 2026-12-02 | Sophos reports Searchlight Labs notified Microsoft about the vulnerability. |
| 2026-12-08 | Microsoft released .NET Framework security updates addressing CVE-2026-142748. |
| 2026-12-09 | Security vendors reported first exploitation in the wild. |
| 2026-12-09 onward | Widespread exploitation, reconnaissance and post-exploitation activity were reported. |
| 2026-12-10 | Further public analysis described suspected agentic tooling in some observed attacks. |
| 2026-12-12 | Palo Alto Networks Unit 42 reported ransomware deployment against a vulnerable Exchange server using the exploit chain. |
| 2026-12-13 onward | Sophos and other researchers reported additional activity and ransomware-related cases. |

*Timeline reflects the cited researchers' reporting and may be updated as additional evidence becomes available.*

## 5. Technical impact and attack surface

Potentially affected environments include IIS servers hosting classic ASP.NET applications on affected .NET Framework versions. Researchers specifically advise inventorying internet-facing and business-critical IIS applications, including applications built by third parties.

Prioritise checking:

- Internet-facing IIS web servers.
- Microsoft Exchange Server web components where applicable.
- SharePoint and other ASP.NET-based applications.
- WSUS and remote-access portals that use affected IIS / ASP.NET components.
- Cloud-hosted Windows workloads and internal IIS servers.

Having IIS installed does not alone prove that a host is vulnerable. Confirm the exact operating system, .NET Framework version, installed updates, application configuration and Microsoft's affected-product guidance.

## 6. Key takeaways for DevOps and Platform Engineers

### Patch and asset management
- Build an inventory of Windows servers, IIS roles, .NET Framework versions and internet exposure.
- Prioritise internet-facing systems and systems hosting sensitive applications.
- Apply the applicable Microsoft security update after testing through the organisation's patch process.
- Verify the installed update; do not rely only on a deployment job reporting success.
- Identify unsupported operating systems and plan migration or compensating controls.

### Infrastructure and network security
- Reduce direct exposure of IIS administration and application endpoints.
- Place public applications behind appropriately configured load balancers, WAFs and network controls.
- Restrict server-to-server traffic using least-privilege network segmentation.
- Ensure management interfaces are reachable only through approved administration paths.
- Treat a WAF as an additional control, not a substitute for patching.

### Identity and secrets
- Review IIS application-pool identities and avoid unnecessarily privileged service accounts.
- Investigate access to ASP.NET machine-key material and other application secrets.
- After confirmed compromise, follow incident-response guidance for rotating affected machine keys, credentials and secrets.
- Store secrets in an approved secrets manager; avoid credentials in source code, images and deployment logs.

### Logging and detection
- Centralise IIS access logs, Windows event logs, endpoint telemetry and network events.
- Alert on unexpected child processes spawned by IIS worker processes.
- Investigate unusual compiler, scripting-engine and build-tool activity initiated by web-worker processes.
- Review unexpected scheduled tasks, new services, new local administrators and outbound connections.
- Preserve relevant logs and forensic evidence before rebuilding or cleaning a compromised host.

### CI/CD and application security
- Maintain a software and runtime inventory for every deployed application.
- Track .NET Framework and Windows patch status as deployment evidence.
- Add dependency and image scanning where applicable.
- Use infrastructure-as-code to standardise hardened IIS deployment settings.
- Gate releases on security policy checks and maintain an emergency patch workflow.

## 7. Key takeaways for Developers

- Identify whether applications use classic ASP.NET and affected .NET Framework versions.
- Keep frameworks and runtime dependencies supported and patched.
- Do not expose diagnostic, administrative or legacy application endpoints unnecessarily.
- Store secrets outside source code and application packages.
- Review application-pool permissions and reduce privileges.
- Ensure security logs capture enough context for incident investigation.
- Test patch compatibility and regression behaviour before production rollout, while prioritising urgent remediation for actively exploited vulnerabilities.

## 8. Incident response checklist

If a server may be affected:

1. **Triage:** Identify the host, application, runtime version, exposure and patch status.
2. **Contain:** Follow the incident-response plan to isolate a suspected compromised server without destroying evidence.
3. **Preserve:** Retain IIS logs, Windows event logs, EDR telemetry, process data and relevant network records.
4. **Investigate:** Look for unexpected IIS worker child processes, new persistence mechanisms, suspicious outbound traffic, secret access and lateral movement.
5. **Scope:** Search for the same indicators across other IIS servers and related workloads.
6. **Eradicate and recover:** Rebuild from trusted images where compromise is confirmed, patch, rotate affected secrets and validate integrity.
7. **Monitor:** Increase monitoring and verify that no persistence or unauthorised access remains.

Do not treat patching alone as sufficient after confirmed compromise. A patch prevents exploitation of the fixed vulnerability; it does not remove an attacker's existing foothold.

## 9. DevSecOps implementation ideas

| Control | Example implementation |
|---|---|
| Asset inventory | Maintain a CMDB or cloud inventory of Windows, IIS and .NET versions |
| Vulnerability management | Continuously scan assets and prioritise actively exploited vulnerabilities |
| Patch automation | Use controlled Windows update management with deployment evidence |
| Network protection | Restrict inbound access and segment application workloads |
| Secrets management | Use a central secrets manager and rotate secrets after confirmed exposure |
| Detection engineering | Alert on unusual child processes from IIS worker processes |
| CI/CD security | Add dependency, configuration and artifact checks |
| Recovery | Maintain tested immutable backups and clean rebuild procedures |

## 10. Validation checklist

- [ ] Confirm whether any Windows hosts run IIS.
- [ ] Inventory .NET Framework versions and affected applications.
- [ ] Compare installed updates against Microsoft's CVE-2026-142748 advisory.
- [ ] Prioritise internet-facing and business-critical systems.
- [ ] Confirm patch installation and application health.
- [ ] Review process creation and IIS logs for suspicious activity.
- [ ] Review machine-key and application-secret exposure where compromise is suspected.
- [ ] Confirm backups and recovery procedures.
- [ ] Record remediation evidence and residual risk.

## 11. Sources and further reading

1. [Sophos — NemesIIS leads to multiple strains of ransomware](https://www.sophos.com/en-us/blog/nemesiis-leads-to-multiple-strains-of-ransomware)
2. [Sophos — NemesIIS Defense Resource Center](https://www.sophos.com/en-us/x-ops/nemesiis-defense-resources)
3. [Palo Alto Networks Unit 42 — NemesIIS: Critical Unauthenticated Vulnerabilities in Microsoft IIS / ASP.NET Actively Exploited](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)
4. [Bitdefender — NemesIIS: AI Agents Joined the Edge Exploitation Playbook in Four Hours](https://www.bitdefender.com/en-us/blog/businessinsights/nemesiis-ai-agents-join-edge-exploitation-playbook-in-four-hours)
5. [Microsoft Security Response Center](https://msrc.microsoft.com/)
6. [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## 12. Notes and verification status

- This document summarises public vendor reporting; it is not an independent forensic investigation.
- Distinguish first observed exploitation, vulnerability disclosure, patch release and article publication dates.
- Verify affected versions and remediation steps against Microsoft's current advisory before making production changes.
- Indicators and tactics can evolve. Keep this document updated as vendors publish corrections or additional analysis.

---

**Repository category:** Real-world cyber attacks  
**Incident folder date:** 2026-12-09  
**Primary learning focus:** Vulnerability management, Windows/IIS security, incident response, patch automation, secrets management and DevSecOps.

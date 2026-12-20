# NemesIIS — Detailed Security Incident Analysis

> **Incident:** NemesIIS / IIS and classic ASP.NET remote code execution  
> **Primary CVE:** CVE-2026-142748  
> **First exploitation reported:** 9 December 2026 (researcher telemetry; timestamps differ by source)  
> **Microsoft disclosure / security update:** 8 December 2026, according to Unit 42  
> **Severity:** Unit 42 reports CVSS 9.8 (Critical)  
> **Audience:** DevOps, Platform Engineering, Windows Administration, Application Security and SOC

## 1. Executive summary

NemesIIS is the name researchers use for a critical unauthenticated code-injection / remote-code-execution flaw in the IIS and classic ASP.NET request-processing and dynamic-compilation path. A remote attacker does not need a normal application account before attempting exploitation. A specially crafted HTTP request can cause vulnerable ASP.NET code-generation behaviour to compile and execute attacker-controlled code in the IIS worker-process context.

This is not a flaw in every IIS application or all .NET software. Exposure depends on the affected Windows/.NET Framework components and configuration. Inventory the actual Windows and .NET versions and compare them with Microsoft's advisory.

Researchers reported real-world exploitation, including reconnaissance, secret discovery, additional tooling, cryptomining, persistence attempts and ransomware in some incidents. Unit 42 reported Sorry ransomware deployment against a vulnerable Exchange server. That is a reported outcome, not proof that every NemesIIS exploitation attempt deploys ransomware.

This report explains the exploit chain at a defensive, conceptual level. It does not reproduce a weaponised HTTP request or exploit code.

## 2. What is the bug?

The root issue is a chain of request-path handling and ASP.NET dynamic-compilation logic flaws. Different components interpret and transform a URL path. Under the vulnerable conditions described by researchers, those transformations do not preserve the security boundary the application expects.

The published analysis describes three interacting behaviours:

1. **Legacy path safety / traversal handling:** a very long URL path, padded with unusual multi-dot path segments, can push legacy ASP.NET path validation into a fallback path that does not correctly prevent traversal outside the web root. Researchers describe access to built-in ASP.NET pages in the Windows component store as part of the chain.
2. **IIS and ASP.NET path/query parsing disagreement:** a cookieless-session URL form combined with a malformed path/query boundary causes IIS's ASP.NET filter and the ASP.NET runtime to disagree about which characters belong to the path and which belong to the query string.
3. **Unsafe source generation:** the ASP.NET VB.NET page-compilation process incorporates path-derived content into generated source without correctly neutralising the relevant characters. Special Unicode quote-like characters and line separators can therefore change the meaning of the generated source.

The security boundary fails because untrusted URL data reaches a code-generation context as if it were safe path text. The resulting generated page can contain attacker-controlled VB.NET statements.

### Why this is serious

- The attacker does not need a valid application login for the reported exploit path.
- The target may be a built-in ASP.NET component rather than a custom vulnerable page.
- Code executes on the server, not in the attacker's browser.
- The attacker inherits the effective permissions of the compromised IIS worker process / application pool.
- A web request can therefore become a server compromise, with access to data and secrets available to that process identity.

## 3. How does the attacker send it?

At a high level, the attacker sends a crafted HTTP request to an exposed IIS/ASP.NET endpoint. It is not a normal login attempt and does not require the attacker to upload an executable first.

Conceptual flow:

1. The attacker discovers or scans for an internet-reachable IIS server that has affected ASP.NET/.NET Framework components and has not been patched.
2. The attacker sends a specially constructed HTTP GET request. Its URL path is deliberately malformed: it uses unusual path segments, a long path, a cookieless-session URL pattern and characters that exploit the parsing/code-generation mismatch.
3. IIS and ASP.NET process the request through different parsing and validation stages.
4. The vulnerable path handling reaches a built-in ASP.NET page outside the expected web-root boundary.
5. The ASP.NET compilation pipeline generates VB.NET source using attacker-influenced path content.
6. The page is compiled and executed by the IIS worker process, commonly named w3wp.exe.
7. The attacker can then attempt discovery, retrieve additional code, access secrets, establish persistence or deploy a payload.

**Key point:** the initial delivery is an HTTP request; the vulnerable server turns data from that request into executable server-side code. The attacker does not need to first log in and manually copy a malware executable to the server.

### Defensive signals in the request

Researchers have described suspicious characteristics such as unusually long request paths, repeated dot-like path segments, unusual Unicode quote/separator encodings, cookieless-session path structures and requests involving default ASP.NET pages in unexpected Windows locations.

Do not build detection around one exact URL string. Attackers can vary request encoding and tooling. Combine request anomalies with process, endpoint and network telemetry.

## 4. What happens after code execution?

Observed post-exploitation activity varies by actor and incident. Public reporting describes these common stages:

| Stage | What the attacker may do | Why it matters |
|---|---|---|
| Initial execution | Run code through the IIS worker process | Web-facing service becomes an execution point |
| Discovery | Identify hostname, users, processes, network and installed software | Maps the environment and possible next targets |
| Secret discovery | Read application configuration, web.config, machine configuration and ASP.NET machine-key material | May expose credentials, signing material or access to connected systems |
| Payload delivery | Retrieve or assemble additional .NET code | Expands attacker capability |
| Persistence | Create accounts, tasks, services, startup entries or application-level persistence | Survives simple process termination |
| Lateral movement | Reuse credentials or tokens to reach other systems | Turns one web server into a route into the wider estate |
| Impact | Deploy ransomware, cryptomining or other tooling | Causes data loss, outage, theft or unauthorised resource use |

### Reported ransomware case

Unit 42 reported a Sorry ransomware deployment following NemesIIS exploitation against a vulnerable Exchange server. The analysis describes execution through trusted Microsoft-signed processes and in-memory techniques. It also reports an observed w3wp.exe to MSBuild.exe process relationship as a high-confidence suspicious signal for that server role.

Unit 42 described the ransomware using AES-256 for file encryption and RSA-2048 to protect the per-run encryption key. This is **not** evidence that RSA-2048 is broken. It is a conventional hybrid-encryption design: symmetric encryption handles files, while public-key cryptography protects the symmetric key.

Exchange application pools running as LocalSystem was a property of the observed Exchange environment. Do not assume every IIS application pool runs as LocalSystem. Check the actual identity and permissions in your environment.

## 5. What mistakes or security gaps allow this to become a major incident?

These are common control failures to investigate. They are not claims that every affected organisation made every mistake.

| Potential gap | Why it creates risk | What a mature company should do |
|---|---|---|
| No complete Windows/IIS/.NET inventory | Vulnerable internet-facing hosts are missed | Maintain asset ownership, runtime version and exposure inventory |
| Slow emergency patching | Known, actively exploited entry point remains open | Risk-based patch SLAs and emergency change process |
| Excessive app-pool privileges | Remote code execution inherits a powerful identity | Dedicated least-privilege application-pool identities |
| Secrets stored in readable config | Web-process compromise can expose credentials and machine keys | Secret manager, ACLs, secret rotation and access monitoring |
| Flat network | Compromised web server can reach databases, identity systems and backups | Segment tiers and restrict egress / east-west traffic |
| No process telemetry | Fileless or in-memory execution is missed | EDR/Sysmon process telemetry and central alerting |
| Trusting only WAF or antivirus | WAF may miss variants; file-only tools miss in-memory activity | Patch plus layered detection and host controls |
| No tested immutable backup | Ransomware can turn an incident into prolonged data loss | Offline/immutable backups and restore drills |
| Poor incident evidence | Logs are missing when responders need to reconstruct the attack | Central, protected, time-synchronised logging |
| No secret rotation after compromise | Attacker may retain access even after patching/rebuild | Rotate exposed credentials, tokens, machine keys and certificates as applicable |

## 6. How should I prevent this as a DevOps engineer?

Think in layers. Your job is not only to patch one server; it is to make the organisation able to find, patch, constrain, monitor and recover every similar server.

### A. Asset inventory and vulnerability management

- Discover every Windows host, IIS role, ASP.NET application and .NET Framework version across on-premises and cloud accounts.
- Map each host to an owner, business service, data classification, internet exposure and maintenance window.
- Compare installed updates with Microsoft's CVE-2026-142748 advisory and affected-product guidance.
- Prioritise internet-facing systems and critical services first.
- Verify patch installation from the host, not just the patch-management job status.
- Restart services or hosts when required by the vendor update, then verify application health.
- Track exceptions with an owner, compensating controls and a deadline.

**DevOps implementation:** use endpoint/configuration inventory, cloud asset inventory, vulnerability management and patch orchestration. Export compliance evidence into a dashboard.

### B. Reduce the blast radius

- Run each IIS application pool with a dedicated low-privilege identity.
- Do not run application pools as LocalSystem or an administrator unless a documented, unavoidable requirement exists.
- Restrict access from web servers to databases, file shares, identity services and management planes.
- Allow outbound network traffic only where the application needs it.
- Keep RDP, WinRM and management endpoints off the public internet; use a controlled bastion or private administration path.
- Separate production workloads from build systems and backup infrastructure.
- Prevent web workloads from modifying backups or infrastructure control planes.

### C. Protect credentials and machine keys

- Keep secrets out of source control, container images, build arguments and plain-text deployment logs.
- Use a central secret store and short-lived workload identity where supported.
- Apply restrictive ACLs to web.config, machine configuration and key stores.
- Monitor access to secrets and sensitive configuration by unexpected processes or identities.
- If compromise is suspected, treat application secrets and ASP.NET machine-key material as potentially exposed. Coordinate machine-key regeneration/rotation with the application owner because it can invalidate authentication cookies, ViewState or other protected application state.
- Rotate service credentials, API tokens, cloud credentials and certificates that the compromised workload could access.
- Do not assume patching alone invalidates stolen secrets.

### D. Detect suspicious execution

Collect and correlate:

- IIS access logs and HTTPERR logs.
- Windows Security and System event logs.
- EDR process and command-line telemetry.
- Sysmon process creation and network connection events, if deployed.
- DNS, firewall, proxy and outbound flow logs.
- Cloud audit events for secret and identity access.

High-value detections include:

- w3wp.exe spawning unexpected shells, scripting engines, download utilities or build tools.
- w3wp.exe launching MSBuild.exe on a server where that is not a documented application behaviour.
- Unexpected child processes such as cmd.exe, powershell.exe, whoami.exe, certutil.exe or schtasks.exe.
- Unusual compiler activity or assemblies loaded by an IIS worker process.
- Newly created local administrators, services, scheduled tasks or application files.
- IIS servers making unexpected outbound connections.
- Access to machine-key material or secret stores outside normal application behaviour.

Treat the process relationship as a strong investigation lead, not universal standalone proof. Baseline legitimate behaviour for each server role.

### E. Secure the delivery pipeline

- Maintain hardened, version-controlled Windows/IIS build configurations.
- Build from trusted, patched base images or standard machine images.
- Scan dependencies and application artifacts.
- Prevent secrets from entering build logs and artifacts.
- Use approvals for production changes but maintain an emergency security-patch path.
- Run configuration compliance checks continuously, not only at provisioning time.
- Rebuild compromised hosts from trusted images instead of attempting to clean an unknown foothold.

### F. Protect data and recovery paths

- Apply least-privilege access to databases, file shares and object storage.
- Encrypt sensitive data at rest and in transit; encryption does not prevent ransomware from encrypting data the compromised process can already write.
- Keep backups immutable or offline and isolate backup credentials from production.
- Test restoration regularly, including database consistency and application recovery.
- Monitor mass file modifications, unusual write rates and backup deletion attempts.
- Define recovery time and recovery point objectives for critical services.

## 7. Detection and investigation checklist

Use this checklist for authorised defensive hunting. Indicators change, and a missing indicator does not prove a system is clean.

- [ ] Review IIS and HTTPERR logs for anomalous long paths, multi-dot segments, unusual Unicode encodings and suspicious default-page requests.
- [ ] Search EDR/Sysmon telemetry for unexpected processes spawned by w3wp.exe.
- [ ] Review compiler and build-tool execution on web servers.
- [ ] Inspect new or modified ASPX/ASHX/ASMX files and unexpected files in temporary directories.
- [ ] Review scheduled tasks, services, local administrators and Run keys for unauthorised changes.
- [ ] Review outbound DNS, proxy and firewall logs from affected servers.
- [ ] Investigate reads of web.config, machine.config, ASP.NET machine keys and secret stores.
- [ ] Check whether the host accessed other servers, cloud APIs, repositories or backup systems.
- [ ] Search the same indicators across all IIS hosts.
- [ ] Preserve evidence and record timestamps before making destructive changes.

A suspicious HTTP request returning 404 or another error does not prove the exploit failed. A later attacker action may have changed the request path, and some post-exploitation activity may continue independently.

## 8. Incident response: what if a server is compromised?

1. **Declare and coordinate:** involve the incident-response/SOC team, Windows/application owners and business stakeholders.
2. **Contain:** isolate the host using the approved response procedure. Preserve a controlled management channel if responders need it.
3. **Preserve evidence:** collect relevant IIS/HTTPERR logs, Windows logs, EDR telemetry, memory where feasible, network records and disk evidence. Avoid wiping or rebuilding before evidence is captured unless immediate safety requires it.
4. **Scope:** identify other IIS servers, reused service credentials, connected databases, cloud identities, repositories and backup systems that may be affected.
5. **Assume exposed secrets are compromised:** identify credentials and machine keys readable by the compromised process. Rotate them in a coordinated order.
6. **Eradicate:** rebuild from a known-good image when compromise is confirmed; patch before reconnecting.
7. **Recover:** restore only trusted data and application artifacts, validate integrity and reconnect in stages.
8. **Monitor:** watch for re-entry, abnormal identity use, new persistence and outbound traffic.
9. **Learn:** document the root cause, time to detect, time to contain, patch coverage and control improvements.

Do not simply delete a suspicious file and return the server to production. Fileless execution, stolen credentials and persistence may remain.

## 9. Practical DevSecOps implementation plan

| Priority | Control | Evidence that it works |
|---|---|---|
| P0 | Find all IIS/.NET hosts and identify vulnerable/unpatched systems | Exported asset list with owner and patch state |
| P0 | Patch affected systems using Microsoft guidance | Host-level update verification and service restart evidence |
| P0 | Investigate internet-facing systems for exploitation | EDR + IIS + network hunt results |
| P1 | Remove excessive app-pool privileges | Documented app-pool identity and permission review |
| P1 | Restrict web-tier network access and egress | Firewall/security-group policy and flow-log review |
| P1 | Centralise protected logs and process telemetry | Alerts tested with benign simulations |
| P1 | Rotate secrets if exposure is suspected | Rotation records and revoked old credentials |
| P1 | Verify immutable backups and restoration | Successful restore-test report |
| P2 | Add patch/compliance gates to infrastructure pipelines | CI policy results and exception workflow |
| P2 | Run an incident tabletop exercise | Recorded actions, owners and remediation items |

## 10. Interview-ready explanation

**Question: Explain NemesIIS and how you would protect a company as a DevOps engineer.**

A strong answer:

"NemesIIS, tracked as CVE-2026-142748, is a critical unauthenticated RCE issue in the IIS and classic ASP.NET request-processing and dynamic-compilation path. Researchers described a chain involving legacy path validation, inconsistent IIS/ASP.NET path parsing and unsafe VB.NET source generation. An attacker sends a crafted HTTP request; vulnerable server-side compilation can then execute attacker-controlled code in the IIS worker-process context.

As a DevOps engineer, I would first inventory all IIS and .NET Framework hosts, prioritise internet-facing systems and verify Microsoft's security updates. I would reduce blast radius with least-privilege app-pool identities, network segmentation and restricted egress. I would centralise IIS, Windows, EDR and network logs, alert on unexpected child processes from w3wp.exe, protect secrets and machine keys, and maintain immutable tested backups. If compromise is suspected, I would isolate the host, preserve evidence, scope connected systems, rotate exposed secrets and rebuild from a trusted patched image. Patching prevents the known exploit; incident response removes the attacker's foothold."

### Questions to practise

1. What is remote code execution, and why is pre-authentication RCE critical?
2. What is the role of w3wp.exe in IIS?
3. Why is w3wp.exe spawning PowerShell or MSBuild suspicious?
4. What is an IIS application pool identity?
5. Why is LocalSystem dangerous for a web application?
6. What is an ASP.NET machine key, and what happens if it is stolen?
7. Why is a WAF not a replacement for patching?
8. How would you identify all vulnerable Windows servers in a hybrid environment?
9. How do network segmentation and egress filtering limit post-exploitation?
10. Why should a compromised host usually be rebuilt instead of merely cleaned?
11. How would you protect backups from ransomware?
12. What evidence would you collect before isolating or rebuilding a server?

## 11. References

1. [Palo Alto Networks Unit 42 — NemesIIS: Critical Unauthenticated Vulnerabilities in Microsoft IIS / ASP.NET Actively Exploited](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/) — vulnerability mechanics and observed ransomware activity.
2. [Sophos — NemesIIS exploitation targets ASP.NET machine keys](https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys) — path handling and dynamic-compilation chain.
3. [Huntress — Exploitation of NemesIIS (CVE-2026-142748)](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) — endpoint and ransomware observations.
4. [Microsoft Security Response Center](https://msrc.microsoft.com/) — use Microsoft's advisory for affected products and exact patch instructions.
5. [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — check current exploitation status and remediation guidance.

## 12. Scope and accuracy notes

- CVE-2026-142748 is the primary vulnerability discussed here. Other IIS vulnerabilities reported around the same period are separate CVEs and must not be conflated with NemesIIS.
- CVSS 9.8 is attributed here to Unit 42's reporting; verify the current CVE record and Microsoft advisory before using severity in a production risk register.
- First-seen dates differ between researchers because telemetry and observation windows differ.
- The ransomware chain and process behaviour described above are observations from particular incidents, not mandatory steps in every exploitation.
- This report is a defensive learning document, not a substitute for vendor instructions or an incident-response team's investigation.

---
**Learning focus:** IIS and ASP.NET internals, RCE, vulnerability management, least privilege, secrets protection, EDR, segmentation, ransomware resilience and incident response.

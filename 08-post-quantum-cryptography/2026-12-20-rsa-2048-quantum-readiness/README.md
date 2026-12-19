# RSA-2048, Quantum Computing and the Post-Quantum Migration

> **Document type:** Cryptography and security engineering note  
> **Last reviewed:** 2026-12-20  
> **Topic:** RSA, elliptic-curve cryptography, quantum risk and post-quantum cryptography  
> **CVE ID:** Not applicable — this is a cryptographic technology and future-risk assessment, not a specific CVE  
> **Audience:** DevOps, DevSecOps, Platform Engineering, Developers, Cloud Security and Security Operations

## Executive summary

RSA is a widely deployed public-key cryptographic algorithm whose classical security relies on the difficulty of factoring a large composite integer into its prime factors. RSA-2048 has **not been publicly demonstrated to be practically broken**. A sufficiently capable, fault-tolerant quantum computer running Shor's algorithm could, in principle, undermine RSA and elliptic-curve cryptography.

This is a reason to plan a controlled migration to post-quantum cryptography (PQC), not to make emergency configuration changes based on rumours. NIST published its first three principal PQC standards in August 2024 and its October 2026 transition guidance describes a staged move away from quantum-vulnerable algorithms.

**Key distinction:** RSA is an algorithm. RSA Security is a company. This document discusses the RSA cryptographic algorithm.

## 1. Overview

- **CVE ID:** Not applicable. No single vulnerability or CVE is being documented here.
- **Published date:** RSA was publicly described in 1977. This note was prepared/reviewed on 2026-12-20.
- **Severity / CVSS:** Not applicable. RSA-2048 is not a CVE and has no CVSS score.
- **Affected product:** Systems, protocols, certificates, libraries and applications that use RSA public-key cryptography.
- **Affected versions:** Depends on the cryptographic library, protocol and key configuration. This is not a software-version vulnerability.
- **Fixed version:** No single fixed version. The long-term mitigation is a planned migration to quantum-resistant cryptographic algorithms and protocols.
- **Official references:** NIST FIPS 203, FIPS 204, FIPS 205 and NIST IR 8547.

### RSA key-size context

| RSA key size | General context |
|---|---|
| RSA-1024 | Obsolete for modern security; replace according to policy. |
| RSA-2048 | Widely deployed and considered secure against known practical classical factoring attacks, but not resistant to a sufficiently capable quantum computer. |
| RSA-3072 | Provides a larger classical security margin than RSA-2048. |
| RSA-4096 | Larger key with additional computational and operational overhead; it does not make RSA quantum-resistant. |

RSA-2048 represents a 2048-bit integer (approximately 617 decimal digits). Multiplying two large primes is straightforward; recovering the secret prime factors from their product is the hard classical problem.

Increasing the RSA key size raises the cost of classical factoring, but does not remove the algorithm's theoretical vulnerability to Shor's algorithm.

## 2. What is the cryptographic risk?

### How RSA works at a high level

1. Two large prime numbers are selected.
2. Their product forms the RSA modulus.
3. A public exponent and private exponent are generated using the RSA key-generation process.
4. The public key can be shared.
5. The private key must be protected.

RSA can be used for digital signatures and, in suitable schemes, encryption or key transport. Modern protocols often use other mechanisms for session-key establishment.

### RSA, ECC and TLS

| Technology | Main role | Quantum risk |
|---|---|---|
| RSA | Public-key signatures; legacy encryption/key-transport use | Shor's algorithm can solve the underlying factoring problem in principle. |
| ECDSA | Digital signatures | Shor's algorithm can solve the underlying elliptic-curve discrete-log problem in principle. |
| ECDH / X25519 | Key agreement | Shor's algorithm can solve the underlying discrete-log problem in principle. |
| ML-KEM | Post-quantum key encapsulation | Designed to resist known classical and quantum attacks; follow NIST and vendor guidance. |
| ML-DSA / SLH-DSA | Post-quantum digital signatures | Designed to provide quantum-resistant signature options. |

**TLS 1.3 clarification:** TLS 1.3 does not support static RSA key exchange. RSA certificates may still be used for authentication through RSA signatures, while ephemeral key agreement is handled separately. A post-quantum migration therefore needs to consider both key establishment and digital signatures.

### Quantum computing and Shor's algorithm

Shor's algorithm, introduced in 1994, is a quantum algorithm for integer factorization and discrete logarithms. A sufficiently large, fault-tolerant quantum computer could use it to threaten RSA and common elliptic-curve public-key systems.

This is a future capability concern. There is no publicly demonstrated practical quantum attack that factors an RSA-2048 modulus.

### Harvest Now, Decrypt Later (HNDL)

An attacker may collect encrypted traffic today and retain it in the hope that a future quantum computer can decrypt it. This matters most for information that must remain confidential for many years, such as government, financial, healthcare, identity and sensitive business data.

HNDL is a credible threat model; it is not proof that stored traffic has already been decrypted by a quantum computer.

## 3. How does it affect infrastructure?

- **Impact on Linux:** Linux hosts may use RSA keys in SSH, TLS certificates, package signing, service-to-service authentication and application libraries. Inventory key types, key sizes, protocol use and library support.
- **Impact on Docker:** Container images may include OpenSSL, Java or other cryptographic libraries and may contain certificates or keys. Keep base images and libraries updated; do not bake private keys into images.
- **Impact on Kubernetes:** API endpoints, ingress controllers, service meshes, admission webhooks and workload mTLS may use RSA or elliptic-curve certificates. Inventory certificate authorities, certificate profiles and TLS termination points.
- **Impact on AWS:** Review TLS configurations, ACM certificates, KMS usage, workload libraries and supported cryptographic options. Do not assume every AWS service or KMS key type can be changed by a customer; verify service-specific support and migration guidance.
- **Impact on application workloads:** Applications may depend on RSA for signing, token validation, S/MIME, software signing, TLS authentication or data exchange. Identify dependencies before changing algorithms.

## 4. Root cause

This is not a software implementation bug with a single patch. The long-term concern comes from the mathematical foundations of widely deployed public-key algorithms:

- RSA relies on the difficulty of integer factorization for classical computers.
- ECC relies on the difficulty of discrete logarithms over elliptic curves for classical computers.
- Shor's algorithm provides a polynomial-time approach to these problems on a sufficiently capable fault-tolerant quantum computer.

The security risk is therefore related to the future capabilities of quantum hardware and the mathematical structure of the algorithms, not simply to weak passwords or a misconfigured firewall.

## 5. Potential security impact

- **Confidentiality:** Previously recorded encrypted traffic could become readable if the public-key key-establishment mechanism is later broken and the attacker has retained the required handshake data.
- **Integrity:** A future attacker able to forge signatures could undermine trust in signed software, certificates, documents or updates.
- **Availability:** Migration and algorithm changes can cause compatibility, performance or certificate-validation failures if deployed without testing.
- **Privilege escalation:** There is no direct privilege-escalation exploit in RSA-2048 itself. However, forged identities or compromised trust chains could enable unauthorised access.
- **Data exposure:** Long-lived sensitive data is at particular risk from HNDL collection.

## 6. Detection and cryptographic inventory

The first task is to discover where RSA and other quantum-vulnerable algorithms are used. Do not infer a system's complete cryptographic posture from a single certificate scan.

### Tools

- OpenSSL: inspect certificates, public keys and TLS handshakes.
- SSH tooling: inspect SSH host and user public-key types.
- Certificate inventory / PKI tools: discover issued certificates and expiry.
- SBOM and dependency scanners: identify cryptographic libraries embedded in applications.
- Cloud and Kubernetes inventory: locate TLS termination, ingress, service-mesh and managed certificate configurations.
- Vendor cryptographic inventories: verify algorithms supported by managed services.

### Example inspection commands

Inspect a PEM certificate:

~~~bash
openssl x509 -in server.crt -noout -text
~~~

Inspect the public key type and size from a certificate:

~~~bash
openssl x509 -in server.crt -pubkey -noout | openssl pkey -pubin -text -noout
~~~

Inspect a remote TLS certificate:

~~~bash
openssl s_client -connect example.com:443 -servername example.com </dev/null
~~~

Inspect an SSH public key:

~~~bash
ssh-keygen -lf ~/.ssh/id_rsa.pub
~~~

Search a repository for common certificate and key file extensions (review results carefully; this is not a complete secret scan):

~~~bash
find . -type f \( -name "*.pem" -o -name "*.crt" -o -name "*.pub" \)
~~~

**Safety:** Do not upload private keys or secret material to public scanners or commit them to Git. Run inventory commands only on systems and files you are authorised to inspect.

### What to record

- Hostname / service / owner.
- Algorithm and key size.
- Certificate issuer and expiry.
- TLS protocol and negotiated key-exchange group.
- Cryptographic library and version.
- Whether the key is used for signing, key establishment or another purpose.
- Vendor support for PQC or hybrid operation.
- Data sensitivity and confidentiality lifetime.

## 7. Remediation and migration

There is no emergency RSA-2048 patch implied by this note. Use a risk-based, standards-led migration.

1. **Inventory:** Discover RSA, ECC, Diffie-Hellman and cryptographic-library dependencies across services.
2. **Prioritise:** Start with high-value systems and data that must remain confidential for a long time.
3. **Remove obsolete configurations:** Replace RSA-1024 and other weak or disallowed configurations according to organisational policy.
4. **Plan PQC:** Evaluate NIST-standardised algorithms and vendor-supported hybrid key exchange.
5. **Test interoperability:** Validate browsers, clients, load balancers, proxies, service meshes, VPNs and partner integrations.
6. **Migrate signatures separately:** Key establishment and digital signatures are different functions and need separate migration plans.
7. **Validate:** Confirm negotiated algorithms, certificate chains, application compatibility and monitoring.
8. **Document exceptions:** Record systems that cannot yet migrate, compensating controls, owners and target dates.

Do not assume that changing an RSA certificate to a larger RSA key makes the system quantum-resistant. RSA-4096 remains a classical public-key algorithm.

## 8. DevSecOps implementation

### CI/CD security
- Maintain an inventory of cryptographic dependencies and certificates.
- Scan dependencies and base images for known vulnerabilities.
- Add policy checks for prohibited key sizes and deprecated algorithms.
- Validate TLS and certificate configuration in staging before production rollout.
- Keep migration changes in version control and require review.

### Container security
- Use maintained base images and cryptographic libraries.
- Avoid storing private keys in Docker images, build arguments or source control.
- Inject secrets at runtime using an approved secret-management system.
- Rebuild and redeploy images when cryptographic libraries require updates.

### Kubernetes security
- Inventory ingress, API server, webhook and service-mesh certificates.
- Manage certificate issuance and rotation through approved PKI automation.
- Test hybrid/PQC support end-to-end; do not assume every Kubernetes component supports the same algorithms.
- Restrict access to private keys and certificate secrets with RBAC.

### Infrastructure as Code
- Standardise TLS policies and certificate configuration in reusable modules.
- Add automated checks for weak protocols and key sizes.
- Record approved exceptions and enforce policy through CI.

### Automated patch and configuration management
- Track operating-system and cryptographic-library updates.
- Test upgrades in a representative environment.
- Verify deployed versions and effective configuration rather than relying only on a successful pipeline status.

## 9. Hands-on lab

### Lab A — Inspect an RSA certificate

Create a temporary self-signed RSA certificate in a disposable lab directory:

~~~bash
mkdir -p rsa-pqc-lab
cd rsa-pqc-lab

openssl genpkey -algorithm RSA \
  -pkeyopt rsa_keygen_bits:2048 \
  -out lab-rsa-private.key

openssl req -new -x509 \
  -key lab-rsa-private.key \
  -out lab-rsa-certificate.crt \
  -days 2 \
  -subj "/CN=localhost"
~~~

Inspect the certificate:

~~~bash
openssl x509 -in lab-rsa-certificate.crt -noout -text
~~~

Inspect the public key:

~~~bash
openssl x509 -in lab-rsa-certificate.crt -pubkey -noout |
  openssl pkey -pubin -text -noout
~~~

### Lab B — Compare key sizes

Generate a second temporary key in the same disposable lab:

~~~bash
openssl genpkey -algorithm RSA \
  -pkeyopt rsa_keygen_bits:3072 \
  -out lab-rsa-3072-private.key
~~~

Compare the public-key sizes and discuss the trade-off between classical security margin, performance and quantum vulnerability.

### Lab C — Create a cryptographic inventory

Create a CSV or JSON inventory with fields for service, certificate type, key size, TLS version, owner, data sensitivity, PQC support and migration status.

**Cleanup:** These are lab-only private keys. Do not reuse them, deploy them, or commit them to Git. Add private-key patterns to .gitignore and delete the lab keys after the exercise.

## 10. Interview questions

1. How does RSA work at a high level?
2. Why is factoring relevant to RSA security?
3. What is the difference between RSA encryption and RSA digital signatures?
4. What is the difference between RSA and ECC?
5. Why does RSA-4096 not solve the quantum-computing threat?
6. What is Shor's algorithm?
7. What is Harvest Now, Decrypt Later?
8. What is the difference between key establishment and digital signatures?
9. Does TLS 1.3 use static RSA key exchange?
10. What is Post-Quantum Cryptography?
11. What are ML-KEM, ML-DSA and SLH-DSA?
12. What is hybrid key exchange, such as X25519MLKEM768?
13. How would you inventory RSA certificates across 100 microservices?
14. How would you manage certificate rotation in Kubernetes?
15. How would you prevent private keys from entering container images?
16. How would you introduce cryptographic policy checks into Jenkins or GitHub Actions?
17. How would you migrate a production service without breaking older clients?
18. How would you validate that a service negotiated the intended TLS key-exchange mechanism?

## 11. References

- [NIST — Post-Quantum Cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547 — Transition to Post-Quantum Cryptography Standards (October 2026)](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- [NIST — Digital Signatures](https://csrc.nist.gov/projects/digital-signatures)
- [NIST — Post-Quantum Cryptography Standards Announcement](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards)

## 12. Lessons learned

- RSA-2048 has not been publicly demonstrated to be practically broken.
- A future cryptographically relevant quantum computer could threaten RSA and ECC.
- Larger RSA keys improve the classical security margin but do not provide post-quantum security.
- TLS key exchange and digital signatures must be inventoried and migrated as separate cryptographic functions.
- HNDL makes long-lived sensitive information a priority for migration planning.
- NIST has published ML-KEM, ML-DSA and SLH-DSA standards; organisations should evaluate supported migration paths.
- DevOps teams should build cryptographic inventories, automate certificate lifecycle management, secure private keys and test algorithm changes.
- Avoid panic-driven changes. Follow standards, vendor guidance, risk assessment and controlled rollout procedures.

---

**Repository category:** Cryptography and post-quantum security  
**Document date:** 2026-12-20  
**Learning focus:** RSA, TLS, ECC, quantum computing, PQC, cryptographic inventory and DevSecOps migration planning

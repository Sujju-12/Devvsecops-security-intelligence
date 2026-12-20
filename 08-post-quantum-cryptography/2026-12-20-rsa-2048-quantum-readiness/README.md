# RSA-2048 and the Quantum Threat — Detailed DevSecOps Analysis

> **Topic:** RSA-2048, Shor's algorithm and post-quantum cryptography (PQC)  
> **Last reviewed:** 20 December 2026  
> **CVE:** Not applicable — RSA-2048 is a cryptographic algorithm/key size, not a CVE  
> **Audience:** DevOps, DevSecOps, Cloud, Platform Engineering and Application Security

## 1. Executive summary

RSA-2048 is a widely used public-key cryptographic configuration. It has **not been publicly demonstrated to be practically broken** by classical computers or by a quantum computer. The concern is that a sufficiently capable, fault-tolerant quantum computer running Shor's algorithm could factor the RSA modulus and recover the private key.

This creates a long-term migration requirement. It is not a reason to randomly replace every RSA certificate today or to claim that company systems are already compromised.

The practical DevOps task is to discover where RSA and other quantum-vulnerable public-key algorithms are used, understand what data and trust depend on them, prioritise long-lived sensitive information, and plan migration to standards-based post-quantum algorithms when the complete product and protocol stack supports them.

**Important connection to NemesIIS:** Unit 42 reported the Sorry ransomware using RSA-2048 to wrap a generated file-encryption key. That describes the attacker's hybrid-encryption design; it is not evidence that RSA-2048 is broken. The NemesIIS vulnerability and the quantum-readiness topic are separate security issues.

## 2. What is RSA-2048?

RSA is an asymmetric (public-key) cryptographic algorithm. It uses a mathematically related public key and private key.

- The **public key** can be shared and is used for operations such as verifying signatures or encrypting data in supported RSA schemes.
- The **private key** must remain secret and is used for operations such as signing or decrypting in supported RSA schemes.
- RSA-2048 means the RSA modulus is 2048 bits long. It does not mean the private key is a 2048-character password.

RSA's classical security relies on the difficulty of factoring a large composite number into its prime factors. Generating the RSA key pair is practical; recovering the private key from the public modulus is considered computationally infeasible with known practical classical methods when modern parameters and padding schemes are used correctly.

### RSA key-size context

| Key size | Practical context |
|---|---|
| RSA-1024 | Obsolete for modern security; replace according to current policy |
| RSA-2048 | Widely deployed; generally considered secure against known practical classical factoring attacks, but not quantum-resistant |
| RSA-3072 / RSA-4096 | Larger classical security margin, with more computation and larger keys; still not quantum-resistant |

Increasing the key size does not change RSA's underlying mathematical vulnerability to Shor's algorithm.

## 3. What exactly is the quantum weakness?

It is not a software bug or CVE. It is a future cryptographic capability risk.

Shor's algorithm is a quantum algorithm that can solve integer factorisation and discrete-logarithm problems efficiently in theory on a sufficiently powerful, fault-tolerant quantum computer.

For RSA:

1. An organisation publishes or shares an RSA public key.
2. An attacker can record that public key and, in some protocols, encrypted traffic and handshake data.
3. A sufficiently capable quantum computer could use Shor's algorithm to factor the public modulus.
4. Recovering the prime factors can enable derivation of the RSA private key.
5. Depending on the key's purpose and the data captured, the attacker may be able to decrypt protected material or forge signatures.

**Current status:** there is no publicly demonstrated practical quantum attack that factors an RSA-2048 modulus. The risk is about future capability and long-lived data, not a claim that RSA-2048 is currently cracked.

## 4. How could an attacker exploit the future risk?

The important defensive model is often called **Harvest Now, Decrypt Later (HNDL)**.

Conceptual sequence:

1. An attacker records encrypted network traffic or collects encrypted data today.
2. The attacker stores the captured material for a long period.
3. A future cryptographically relevant quantum computer becomes available.
4. If the captured data depended on quantum-vulnerable key establishment, the attacker may be able to recover the session secrets and decrypt the stored traffic.
5. Sensitive information that was expected to remain confidential for many years may then be exposed.

This is not an active exploit request sent to a server today. It is a collection-and-retention strategy based on a possible future cryptographic capability.

### Which data should be prioritised?

Prioritise data where the required confidentiality lifetime is long:

- Government, defence and critical-infrastructure information.
- Financial and identity information.
- Healthcare and personal records.
- Intellectual property, source code and trade secrets.
- Long-lived customer and business contracts.
- Backups and archives containing sensitive information.

Ask: **If someone captures this encrypted data today, would it still cause serious harm if decrypted 10, 15 or 20 years from now?** The time horizon depends on the data and organisation.

## 5. RSA, ECC, TLS and symmetric encryption

Not all cryptography is affected in the same way.

| Technology | Purpose | Quantum consideration |
|---|---|---|
| RSA | Public-key signatures and legacy encryption/key transport | Shor's algorithm threatens RSA in principle |
| ECDSA | Digital signatures | Shor's algorithm threatens common elliptic-curve signature schemes in principle |
| ECDH / X25519 | Key agreement | Shor's algorithm threatens discrete-log-based key agreement in principle |
| AES-128 / AES-256 | Symmetric encryption | Grover's algorithm changes the security analysis; it does not break AES in the same way Shor threatens RSA |
| SHA-2 / SHA-3 | Hash functions | Quantum search affects security margins; use current standards and appropriate output sizes |
| ML-KEM | Post-quantum key encapsulation | NIST-standardised PQC key-establishment mechanism |
| ML-DSA / SLH-DSA | Post-quantum digital signatures | NIST-standardised PQC signature schemes |

### Important TLS 1.3 clarification

TLS 1.3 does not support static RSA key exchange. An RSA certificate can still be used for authentication/signatures while ephemeral key agreement is performed separately. Therefore, a cryptographic inventory must distinguish:

- The certificate/signature algorithm.
- The key-establishment mechanism.
- The negotiated TLS version and cipher suite.
- The library and implementation that provide the cryptography.

Replacing an RSA certificate alone does not automatically make the key exchange post-quantum.

## 6. What mistakes do companies make?

| Organisational gap | Why it matters | Better practice |
|---|---|---|
| No cryptographic inventory | Teams do not know where RSA/ECC are used | Build a service-by-service inventory |
| Treating every RSA use the same | Signatures and key establishment have different migration needs | Record the cryptographic purpose |
| Waiting until a deadline | Large organisations need time to update vendors, clients, PKI and devices | Start discovery and compatibility testing early |
| Ignoring third-party dependencies | A vendor library or appliance may block migration | Track vendor PQC roadmaps and upgrade paths |
| Hard-coded algorithms | Applications cannot switch algorithms safely | Build cryptographic agility and configurable policies |
| Private keys poorly protected | A quantum migration does not fix ordinary key theft | Use KMS/HSM/secret management and least privilege |
| No certificate lifecycle automation | Manual rotation causes outages and expired certificates | Automate issuance, renewal and validation |
| Assuming larger RSA solves quantum risk | RSA-4096 is still RSA | Plan for PQC algorithms, not only larger RSA keys |

## 7. How should a DevOps engineer protect company data?

### A. Discover cryptography across the estate

Inventory more than public website certificates. Include:

- Public and internal TLS certificates.
- Ingress controllers, load balancers, API gateways and reverse proxies.
- Kubernetes API server, admission webhooks and service-mesh mTLS.
- SSH host and user authentication keys.
- VPN and network-device tunnels.
- JWT signing keys and identity federation.
- Code-signing, package-signing and firmware-signing systems.
- Databases, backups, object storage and application-level encryption.
- Cloud KMS keys, HSMs and managed certificate services.
- Third-party SaaS, appliances and partner connections.

For each use, record service owner, algorithm, key size, purpose, certificate/key lifecycle, library, vendor support, data sensitivity and migration status. Never place the private key itself in the inventory.

### B. Protect keys now

PQC migration is not a substitute for good key management:

- Store private keys in approved KMS/HSM or secret-management services.
- Restrict key use with least-privilege identities and access policies.
- Enable audit logging for key creation, use, rotation and deletion.
- Avoid private keys in Git, container images, CI logs and build artifacts.
- Rotate keys when compromise is suspected and follow cryptoperiod policy.
- Back up key material only through approved, controlled mechanisms.

### C. Prepare applications and infrastructure for cryptographic agility

- Avoid hard-coding one algorithm across application code and infrastructure.
- Keep cryptographic libraries and runtimes supported.
- Track PQC support from cloud, OS, browser, proxy, load-balancer and service-mesh vendors.
- Test hybrid key exchange where vendors provide supported implementations.
- Measure handshake size, latency, CPU, memory and compatibility impacts.
- Maintain a rollback plan and staged rollout.
- Treat digital-signature migration as a separate workstream from key establishment.

### D. Secure CI/CD and containers

- Generate SBOMs and identify cryptographic libraries in application artifacts.
- Scan dependencies and base images for known vulnerabilities.
- Keep base images and OpenSSL/JDK/runtime versions maintained.
- Add policy checks for obsolete algorithms and prohibited key sizes.
- Use secret injection at runtime; do not bake private keys into Docker images.
- Sign artifacts using approved signing systems and protect signing keys.
- Verify that deployed services use the intended TLS and cryptographic configuration.

### E. Kubernetes and cloud

- Inventory certificates and keys used by ingress, service mesh, API endpoints and webhooks.
- Restrict access to Kubernetes Secrets with RBAC; use external secret stores where appropriate.
- Automate certificate issuance and renewal.
- Confirm whether the cloud service itself supports PQC or hybrid modes; managed services have service-specific limitations.
- Record cloud KMS key specifications and usage, but do not assume every existing key can be converted in place.
- Test end-to-end through the real load balancer, proxy and client path.

## 8. Practical cryptographic inventory commands

These commands inspect public certificates and public keys. Run them only on systems and files you are authorised to inspect.

Inspect a certificate:

```bash
openssl x509 -in server.crt -noout -text
```

Extract and inspect its public key:

```bash
openssl x509 -in server.crt -pubkey -noout |
  openssl pkey -pubin -text -noout
```

Inspect a remote TLS endpoint's certificate and handshake:

```bash
openssl s_client -connect example.com:443 -servername example.com </dev/null
```

Inspect an SSH public key:

```bash
ssh-keygen -lf ~/.ssh/id_rsa.pub
```

Find likely certificate/public-key files in a repository:

```bash
find . -type f \( -name "*.pem" -o -name "*.crt" -o -name "*.pub" \)
```

This file search is not a complete cryptographic inventory and must not be used to locate or upload private keys to public services.

## 9. NIST post-quantum standards to know

NIST published three principal PQC standards in August 2024:

| Standard | Algorithm | Role |
|---|---|---|
| FIPS 203 | ML-KEM | Key encapsulation / shared-secret establishment |
| FIPS 204 | ML-DSA | Digital signatures |
| FIPS 205 | SLH-DSA | Hash-based digital signatures |

NIST IR 8547 (October 2026) provides transition guidance for moving away from quantum-vulnerable public-key algorithms. Follow current NIST publications and product-vendor implementation guidance; do not invent your own cryptographic algorithm or deploy experimental code in production.

## 10. A practical migration roadmap for a company

| Phase | DevOps / Security action | Deliverable |
|---|---|---|
| 1. Discover | Inventory certificates, keys, protocols, libraries and vendors | Cryptographic inventory |
| 2. Classify | Identify data confidentiality lifetime and criticality | Prioritised risk register |
| 3. Assess | Check vendor PQC support and application compatibility | Gap and dependency report |
| 4. Pilot | Test supported hybrid key exchange and PQC signatures in non-production | Performance and interoperability results |
| 5. Migrate | Roll out approved changes in stages | Migration evidence |
| 6. Validate | Confirm negotiated algorithms, signatures, clients and service health | Test and monitoring results |
| 7. Retire | Disable obsolete quantum-vulnerable options according to policy and standards timelines | Updated crypto policy |

Do not switch off RSA everywhere without understanding its role and compatibility dependencies. Migration is a controlled programme, not a one-line configuration change.

## 11. Hands-on lab: inspect RSA-2048 with OpenSSL

Use a disposable local directory. This creates a temporary test key; it is not for production.

```bash
mkdir -p rsa-pqc-lab
cd rsa-pqc-lab

openssl genpkey -algorithm RSA \
  -pkeyopt rsa_keygen_bits:2048 \
  -out lab-private.key

openssl req -new -x509 \
  -key lab-private.key \
  -out lab-certificate.crt \
  -days 2 \
  -subj "/CN=localhost"
```

Inspect the certificate and public key:

```bash
openssl x509 -in lab-certificate.crt -noout -text
openssl x509 -in lab-certificate.crt -pubkey -noout |
  openssl pkey -pubin -text -noout
```

Generate a second lab key to compare classical key sizes:

```bash
openssl genpkey -algorithm RSA \
  -pkeyopt rsa_keygen_bits:3072 \
  -out lab-private-3072.key
```

Observe that the key is larger, but the algorithm is still RSA and therefore not post-quantum. Delete the lab private keys when finished. Never commit private keys to Git.

## 12. Interview questions and model points

1. **Is RSA-2048 broken today?** No publicly demonstrated practical break. The concern is a future sufficiently capable fault-tolerant quantum computer.
2. **What is Shor's algorithm?** A quantum algorithm for factoring integers and solving discrete logarithms, threatening RSA and ECC in principle.
3. **What is HNDL?** Harvest encrypted data now and retain it for possible decryption after future quantum capability becomes available.
4. **Does RSA-4096 solve the quantum threat?** No. It increases the classical security margin but remains RSA.
5. **Does TLS 1.3 use static RSA key exchange?** No. RSA may still be used for certificate authentication/signatures.
6. **What is the difference between ML-KEM and ML-DSA?** ML-KEM establishes shared secrets; ML-DSA is a digital-signature algorithm.
7. **How would you inventory cryptography in 100 microservices?** Combine certificate scans, ingress/service-mesh configuration, SBOMs, runtime/library inventories, code searches and service-owner confirmation.
8. **How would you prevent private keys entering a Docker image?** Use runtime secret injection, secret scanning, build controls, image inspection and restricted signing/key services.
9. **How would you migrate without breaking production?** Confirm vendor support, pilot in staging, test clients and intermediaries, measure performance, roll out gradually and retain a rollback path.
10. **What is cryptographic agility?** Designing systems so approved cryptographic algorithms and parameters can be changed without rebuilding the entire application architecture.

## 13. References

1. [NIST IR 8547 — Transition to Post-Quantum Cryptography Standards (October 2026)](https://csrc.nist.gov/pubs/ir/8547/final)
2. [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
3. [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
4. [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
5. [NIST Post-Quantum Cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography)
6. [NIST NCCoE — Migration to Post-Quantum Cryptography FAQ](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/FAQ/)
7. [RFC 9958 — Post-Quantum Cryptography for Engineers](https://www.rfc-editor.org/rfc/rfc9958.html)

## 14. Key takeaways

- RSA-2048 is not a CVE and has no CVSS score.
- RSA-2048 has not been publicly demonstrated to be practically broken.
- A sufficiently capable quantum computer running Shor's algorithm could threaten RSA and ECC.
- HNDL makes long-lived sensitive information a priority for migration planning.
- RSA-4096 is not post-quantum cryptography.
- Key establishment and digital signatures require separate migration planning.
- DevOps should inventory cryptography, secure private keys, automate certificates, keep libraries current and test vendor-supported PQC/hybrid options.
- The RSA-2048 reference in the NemesIIS ransomware report describes the attacker's encryption design; it is not evidence that RSA-2048 itself is vulnerable today.

---
**Learning focus:** RSA, ECC, TLS, quantum computing, HNDL, NIST PQC standards, cryptographic inventory and DevSecOps migration.

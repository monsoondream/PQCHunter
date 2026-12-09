# PQCHunter

**Post-Quantum Cryptographic Discovery, CBOM & CNSA 2.0 Auditor**

## What

PQCHunter scans a computer, server, container image or firmware folder for its cryptography settings (configs and certificates), and lists the algorithm identifiers found in program files.
It writes a CycloneDX 1.6 **Cryptographic Bill of Materials (CBOM)** and rates each finding **PASS** (CNSA 2.0), **INTERIM** (CNSA 1.0) or **FAIL** (neither), following the NSA advisory PP-26-4956 strictly ([link](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)). Each finding quotes the advisory lines it rests on and says how to fix it.
It is one small binary for Linux, macOS and Windows (on Linux also as a static build that runs without glibc), and grows through community rule packs.

## Why

Quantum computers or the new technological discoveries will break today's public-key cryptography. PQCHunter shows what to change and in what order as well as provides CBOM to ensure interoperability. 

**Verdicts**

| Verdict | Meaning | Example |
|---|---|---|
| **PASS** | CNSA 2.0 (advisory Table I) | ML-KEM-1024 only; ML-DSA-87; AES-256; TLS 1.3 only |
| **INTERIM** | CNSA 1.0 (Table II): the advisory's approved fallback. Not quantum-safe | P-384, RSA-3072+, TLS 1.2 with AES-256/SHA-384; the `SecP384r1MLKEM1024` hybrid |
| **FAIL** | Approved in neither (Action 1) | X25519, `X25519MLKEM768`, P-256, RSA-2048, SHA-256, Ed25519 |
| **NOT RATED** | A crypto setting was found but cannot be rated exactly (exit code 4; CI should treat it as **not passed**) | `HIGH:!aNULL`, an unknown name, Curve P-521, a certificate whose issuer was not found (see [usage](https://github.com/monsoondream/PQCHunter/blob/main/docs/guides/usage.md#certificates-how-the-signer-is-found)) |
| **INFO** | Recorded for the inventory, not rated | a certificate path; an RSA identifier in `libcrypto` |

For a list of options (e.g., TLS groups), the **weakest** option decides, and the report also names the **best** option offered. Every finding shows the advisory lines it rests on and the fix (the CNSA 2.0 target and the CNSA 1.0 interim step).

More: [how each value is rated](https://github.com/monsoondream/PQCHunter/blob/main/docs/guides/PQC-classification-method.md), with the full tables.

## How 

Install (Linux, macOS; Windows and other systems: see the install guide):

```sh
curl -fsSL https://raw.githubusercontent.com/monsoondream/PQCHunter/main/scripts/install.sh | sh
```

Scan this machine and write the report:

```sh
pqchunter-cli --output host.cdx.json all
```

The installer picks the build for your machine and always checks its SHA-256 checksum. When [cosign](https://docs.sigstore.dev/) is installed, it also checks the release signature. To make that check required:

```sh
curl -fsSL https://raw.githubusercontent.com/monsoondream/PQCHunter/main/scripts/install.sh | PQCHUNTER_REQUIRE_COSIGN=1 sh
```

Rate the SSH and TLS services on a network (with nmap and the `nmap-to-cbom` converter; scan only networks you are authorized to scan): [network scan guide](https://github.com/monsoondream/PQCHunter/blob/main/docs/guides/network-scan.md).

More: [install and verification](https://github.com/monsoondream/PQCHunter/blob/main/docs/guides/install.md) · [usage](https://github.com/monsoondream/PQCHunter/blob/main/docs/guides/usage.md) · [development and rule packs](https://github.com/monsoondream/PQCHunter/blob/main/docs/guides/development.md)

## Licence

[Apache License 2.0](https://github.com/monsoondream/PQCHunter/blob/main/LICENSE), including the rule packs. Contributing: [CONTRIBUTING](https://github.com/monsoondream/PQCHunter/blob/main/docs/CONTRIBUTING.md) · Security problems: [SECURITY](https://github.com/monsoondream/PQCHunter/blob/main/docs/SECURITY.md)

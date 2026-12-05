# PQC classification method (quick reference)

This page says how PQCHunter rates what it finds. It follows one document strictly: the NSA advisory **PP-26-4956, "Immediate Actions to Push Toward Post-Quantum" (Dec 2026)** ([link](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)).

## The groups

| Result | Meaning | From the advisory |
|---|---|---|
| **PASS** | CNSA 2.0 | Table I: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512 (LMS/XMSS only for firmware signing; SHA3-384/512 only inside hardware) |
| **INTERIM** | CNSA 1.0: the approved fallback, not quantum-safe | Table II: ECDH/ECDSA P-384, RSA and DH of at least 3072 bits, AES-256, SHA-384. Action 2 ("Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines") and Action 6 ("An interim solution may be to update to use CNSA 1.0 algorithms") |
| **FAIL** | Approved in neither | Action 1: "algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)" |
| **NOT RATED** | A crypto setting was found but cannot be rated exactly | — (exit code 4) |
| **INFO** | Inventory only (a file path, an unused line, an identifier in a program) | — |

Exit codes: 0 PASS, 1 FAIL, 2 error or nothing scanned, 3 INTERIM, 4 NOT RATED. Order: 2 > 1 > 4 > 3 > 0.

## How a value is rated

1. **Every entry of a list counts.** A peer can pick any entry, so the weakest one decides. The report also names the best one ("Best offered").
2. **Names must be in a checked table.** An unknown name, or a name in the wrong case where the program cares about case (OpenSSL cipher names, OpenSSH names), gives NOT RATED.
3. **Built-in lists.** Words such as `DEFAULT`, `HIGH`, or an OpenSSH list starting with `+`, depend on the program's own list, which a file scan cannot read. Such a list is FAIL only if a FAIL name written in the file stays in it; otherwise NOT RATED.
4. **Where the advisory does not decide**, the entry is NOT RATED with the reason, unless something else in the same list or certificate is FAIL:
   - Curve P-521: Table II lists P-384 only, but Action 1 does not flag P-521.
   - `ffdhe3072` and larger: Table II cites RFC 3526 groups; these are RFC 7919 groups.
   - SSH `rsa-sha2-512`: the key size is not part of the algorithm name.
   - SSH `ssh-xmss@openssh.com`: the advisory approves XMSS only for signing software and firmware.
   - A certificate whose issuer was not found (in the scan, `--ca-path` or the system trust store): it cannot be PASS, and is INTERIM or FAIL depending on the issuer's key. See [usage](usage.md#certificates-how-the-signer-is-found).
5. **Hybrid key exchange.** `SecP384r1MLKEM1024` is INTERIM (project decision D2). The advisory only says: "If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications." The report says this.
6. **Certificates.** The key and the signature are rated separately; the worse one decides. RSA size is read from the key; the EC curve from the key parameters. The signature is rated with the key that checks it: its own (self-signed) or its issuer's.
7. **TLS 1.2 cipher settings** are INFO ("not used") when the server allows TLS 1.3 only.
8. **Go programs (Kubernetes, etcd)** name TLS 1.2 suites the Go way (`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`). Each Go name has the grade of the same suite in the OpenSSL table (`tls12_cipher_suites_go_names` below). TLS 1.3 names in such a list change nothing (Go does not let TLS 1.3 suites be set). The verdict covers the suites only: the ECDHE group is Go's built-in choice.
9. **nginx defaults.** A setting in `http`, `stream` or `mail` with no `server` block in the scanned files is rated as written: it is the default every server in that block would use.
10. **SSH ML-DSA names.** `ssh-mldsa87-p384` (ML-DSA-87 with ECDSA P-384, from OpenSSH development code, in no release, off by default) is INTERIM: both parts are approved, but the advisory does not say what such a pair counts as. It is not a CNSA 2.0 pass despite "mldsa87" in its name. Every finding with this name says so, with the other easy misreadings, and the CBOM adds `pqchunter:composite_parts`, `pqchunter:composite_source` and `pqchunter:advisory_decides`. `ssh-mldsa44-ed25519` (on by default from OpenSSH 10.6) is FAIL: it resists quantum attack, but ML-DSA-44 is not ML-DSA-87 and EdDSA is flagged.
11. **SSH host keys are shown, not rated.** sshd signs with the private key, which is never opened, and ignores a public key file that does not match it, so a `.pub` file does not prove which key the server uses. Each host key is an INFO row with its type, size and what that type is worth; it never changes a verdict or the exit code. See [usage](usage.md#openssh-server).
12. **sshd's command line wins.** When the sshd service starts sshd with `-f`, with `-o` setting an algorithm list, a host key setting or `Include`, or with a variable that is not empty (RHEL 8 passes its crypto policy this way), the lists in `sshd_config` may not be the ones sshd uses, so they are NOT RATED.

## What each finding shows

Each finding shows: the result, what was found, file and line, why, the advisory lines it rests on (quoted word for word), and the fix: the CNSA 2.0 target and, for FAIL, the CNSA 1.0 interim step. Use `--brief` to see only the result line. The same lines are in the CBOM as `pqchunter:advisory_N`, `pqchunter:fix_target` and `pqchunter:fix_interim`.

## Machine-readable tables

This block is checked by a test (`crates/pqchunter-cli/tests/classification_doc.rs`) against the tables in the code, so it is always the list the scanner uses.

<!-- BEGIN pqc-classification.json -->
```json
{
  "advisory": "NSA PP-26-4956, Immediate Actions to Push Toward Post-Quantum (Dec 2026)",
  "exit_codes": {
    "0": "PASS",
    "1": "FAIL",
    "2": "error or nothing scanned",
    "3": "INTERIM",
    "4": "NOT RATED"
  },
  "groups": {
    "FAIL": "approved in neither (Action 1)",
    "INFO": "inventory only",
    "INTERIM": "CNSA 1.0 (Table II), the approved fallback (Actions 2 and 6)",
    "NOT RATED": "found, but cannot be rated exactly",
    "PASS": "CNSA 2.0 (Table I)"
  },
  "key_exchange": {
    "FAIL": [
      "MLKEM768",
      "MLKEM512",
      "X25519MLKEM768",
      "SecP256r1MLKEM768",
      "curveSM2MLKEM768",
      "SecP256r1MLKEM512",
      "MLKEM512X25519",
      "mlkem768x25519-sha256",
      "mlkem768nistp256-sha256",
      "X25519Kyber768Draft00",
      "SecP256r1Kyber768Draft00",
      "sntrup761x25519-sha512",
      "sntrup761x25519-sha512@openssh.com",
      "sntrup4591761x25519-sha512@tinyssh.org",
      "x25519",
      "x448",
      "secp256r1",
      "P-256",
      "prime256v1",
      "secp256k1",
      "secp224r1",
      "secp224k1",
      "secp192r1",
      "secp192k1",
      "secp160r1",
      "secp160r2",
      "secp160k1",
      "sect163k1",
      "sect163r1",
      "sect163r2",
      "sect193r1",
      "sect193r2",
      "sect233k1",
      "sect233r1",
      "sect239k1",
      "sect283k1",
      "sect283r1",
      "sect409k1",
      "sect409r1",
      "sect571k1",
      "sect571r1",
      "brainpoolP256r1",
      "brainpoolP384r1",
      "brainpoolP512r1",
      "brainpoolP256r1tls13",
      "brainpoolP384r1tls13",
      "brainpoolP512r1tls13",
      "GC256A",
      "GC256B",
      "GC256C",
      "GC256D",
      "GC512A",
      "GC512B",
      "GC512C",
      "curveSM2",
      "ffdhe2048",
      "diffie-hellman-group14-sha256",
      "diffie-hellman-group14-sha1",
      "diffie-hellman-group1-sha1",
      "diffie-hellman-group-exchange-sha256",
      "diffie-hellman-group-exchange-sha1",
      "curve25519-sha256",
      "curve25519-sha256@libssh.org",
      "ecdh-sha2-nistp256"
    ],
    "INTERIM": [
      "SecP384r1MLKEM1024",
      "secp384r1",
      "P-384",
      "ecdh-sha2-nistp384",
      "diffie-hellman-group16-sha512",
      "diffie-hellman-group18-sha512"
    ],
    "NOT RATED (advisory unclear)": [
      "MLKEM1024X448",
      "secp521r1",
      "P-521",
      "ffdhe3072",
      "ffdhe4096",
      "ffdhe6144",
      "ffdhe8192",
      "ecdh-sha2-nistp521"
    ],
    "PASS": [
      "MLKEM1024"
    ]
  },
  "ssh_ciphers": {
    "FAIL": [
      "aes128-gcm@openssh.com",
      "aes128-ctr",
      "aes128-cbc",
      "aes192-ctr",
      "aes192-cbc",
      "chacha20-poly1305@openssh.com",
      "3des-cbc",
      "arcfour",
      "arcfour128",
      "arcfour256",
      "blowfish-cbc",
      "cast128-cbc",
      "acss@openssh.org"
    ],
    "PASS": [
      "aes256-gcm@openssh.com",
      "aes256-ctr",
      "aes256-cbc",
      "rijndael-cbc@lysator.liu.se"
    ]
  },
  "ssh_macs": {
    "FAIL": [
      "hmac-sha2-256",
      "hmac-sha2-256-etm@openssh.com",
      "hmac-sha1",
      "hmac-sha1-96",
      "hmac-sha1-etm@openssh.com",
      "hmac-sha1-96-etm@openssh.com",
      "hmac-md5",
      "hmac-md5-96",
      "hmac-md5-etm@openssh.com",
      "hmac-md5-96-etm@openssh.com",
      "umac-64@openssh.com",
      "umac-128@openssh.com",
      "umac-64-etm@openssh.com",
      "umac-128-etm@openssh.com",
      "hmac-ripemd160",
      "hmac-ripemd160@openssh.com",
      "hmac-ripemd160-etm@openssh.com",
      "hmac-sha2-256-96"
    ],
    "NOT RATED (advisory unclear)": [
      "hmac-sha2-512-96"
    ],
    "PASS": [
      "hmac-sha2-512",
      "hmac-sha2-512-etm@openssh.com"
    ]
  },
  "ssh_signatures": {
    "FAIL": [
      "ssh-mldsa44-ed25519",
      "ssh-mldsa44-ed25519-cert",
      "ssh-mldsa44-ed25519@openssh.com",
      "ssh-mldsa44-ed25519-cert-v01@openssh.com",
      "rsa-sha2-256",
      "rsa-sha2-256-cert-v01@openssh.com",
      "ssh-rsa",
      "ssh-rsa-cert-v01@openssh.com",
      "ssh-ed25519",
      "ssh-ed25519-cert-v01@openssh.com",
      "sk-ssh-ed25519@openssh.com",
      "sk-ssh-ed25519-cert-v01@openssh.com",
      "ecdsa-sha2-nistp256",
      "ecdsa-sha2-nistp256-cert-v01@openssh.com",
      "sk-ecdsa-sha2-nistp256@openssh.com",
      "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
      "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
      "ssh-dss",
      "ssh-dss-cert-v01@openssh.com",
      "ssh-rsa-cert-v00@openssh.com",
      "ssh-dss-cert-v00@openssh.com"
    ],
    "INTERIM": [
      "ssh-mldsa87-p384",
      "ssh-mldsa87-p384-cert",
      "ecdsa-sha2-nistp384",
      "ecdsa-sha2-nistp384-cert-v01@openssh.com"
    ],
    "NOT RATED (advisory unclear)": [
      "ssh-xmss@openssh.com",
      "ssh-xmss-cert-v01@openssh.com",
      "ecdsa-sha2-nistp521",
      "ecdsa-sha2-nistp521-cert-v01@openssh.com",
      "rsa-sha2-512",
      "rsa-sha2-512-cert-v01@openssh.com"
    ]
  },
  "tls12_cipher_suites": {
    "FAIL": [
      "ADH-AES128-GCM-SHA256",
      "ADH-AES128-SHA",
      "ADH-AES128-SHA256",
      "ADH-AES256-GCM-SHA384",
      "ADH-AES256-SHA",
      "ADH-AES256-SHA256",
      "ADH-CAMELLIA128-SHA",
      "ADH-CAMELLIA128-SHA256",
      "ADH-CAMELLIA256-SHA",
      "ADH-CAMELLIA256-SHA256",
      "AECDH-AES128-SHA",
      "AECDH-AES256-SHA",
      "AECDH-NULL-SHA",
      "AES128-CCM",
      "AES128-CCM8",
      "AES128-GCM-SHA256",
      "AES128-SHA",
      "AES128-SHA256",
      "AES256-CCM",
      "AES256-CCM8",
      "AES256-SHA",
      "AES256-SHA256",
      "ARIA128-GCM-SHA256",
      "ARIA256-GCM-SHA384",
      "CAMELLIA128-SHA",
      "CAMELLIA128-SHA256",
      "CAMELLIA256-SHA",
      "CAMELLIA256-SHA256",
      "DHE-DSS-AES128-GCM-SHA256",
      "DHE-DSS-AES128-SHA",
      "DHE-DSS-AES128-SHA256",
      "DHE-DSS-AES256-GCM-SHA384",
      "DHE-DSS-AES256-SHA",
      "DHE-DSS-AES256-SHA256",
      "DHE-DSS-ARIA128-GCM-SHA256",
      "DHE-DSS-ARIA256-GCM-SHA384",
      "DHE-DSS-CAMELLIA128-SHA",
      "DHE-DSS-CAMELLIA128-SHA256",
      "DHE-DSS-CAMELLIA256-SHA",
      "DHE-DSS-CAMELLIA256-SHA256",
      "DHE-PSK-AES128-CBC-SHA",
      "DHE-PSK-AES128-CBC-SHA256",
      "DHE-PSK-AES128-CCM",
      "DHE-PSK-AES128-CCM8",
      "DHE-PSK-AES128-GCM-SHA256",
      "DHE-PSK-AES256-CBC-SHA",
      "DHE-PSK-AES256-CBC-SHA384",
      "DHE-PSK-AES256-CCM",
      "DHE-PSK-AES256-CCM8",
      "DHE-PSK-AES256-GCM-SHA384",
      "DHE-PSK-ARIA128-GCM-SHA256",
      "DHE-PSK-ARIA256-GCM-SHA384",
      "DHE-PSK-CAMELLIA128-SHA256",
      "DHE-PSK-CAMELLIA256-SHA384",
      "DHE-PSK-CHACHA20-POLY1305",
      "DHE-PSK-NULL-SHA",
      "DHE-PSK-NULL-SHA256",
      "DHE-PSK-NULL-SHA384",
      "DHE-RSA-AES128-CCM",
      "DHE-RSA-AES128-CCM8",
      "DHE-RSA-AES128-GCM-SHA256",
      "DHE-RSA-AES128-SHA",
      "DHE-RSA-AES128-SHA256",
      "DHE-RSA-AES256-CCM",
      "DHE-RSA-AES256-CCM8",
      "DHE-RSA-AES256-SHA",
      "DHE-RSA-AES256-SHA256",
      "DHE-RSA-ARIA128-GCM-SHA256",
      "DHE-RSA-ARIA256-GCM-SHA384",
      "DHE-RSA-CAMELLIA128-SHA",
      "DHE-RSA-CAMELLIA128-SHA256",
      "DHE-RSA-CAMELLIA256-SHA",
      "DHE-RSA-CAMELLIA256-SHA256",
      "DHE-RSA-CHACHA20-POLY1305",
      "ECDHE-ARIA128-GCM-SHA256",
      "ECDHE-ARIA256-GCM-SHA384",
      "ECDHE-ECDSA-AES128-CCM",
      "ECDHE-ECDSA-AES128-CCM8",
      "ECDHE-ECDSA-AES128-GCM-SHA256",
      "ECDHE-ECDSA-AES128-SHA",
      "ECDHE-ECDSA-AES128-SHA256",
      "ECDHE-ECDSA-AES256-CCM",
      "ECDHE-ECDSA-AES256-CCM8",
      "ECDHE-ECDSA-AES256-SHA",
      "ECDHE-ECDSA-ARIA128-GCM-SHA256",
      "ECDHE-ECDSA-ARIA256-GCM-SHA384",
      "ECDHE-ECDSA-CAMELLIA128-SHA256",
      "ECDHE-ECDSA-CAMELLIA256-SHA384",
      "ECDHE-ECDSA-CHACHA20-POLY1305",
      "ECDHE-ECDSA-NULL-SHA",
      "ECDHE-PSK-AES128-CBC-SHA",
      "ECDHE-PSK-AES128-CBC-SHA256",
      "ECDHE-PSK-AES256-CBC-SHA",
      "ECDHE-PSK-AES256-CBC-SHA384",
      "ECDHE-PSK-CAMELLIA128-SHA256",
      "ECDHE-PSK-CAMELLIA256-SHA384",
      "ECDHE-PSK-CHACHA20-POLY1305",
      "ECDHE-PSK-NULL-SHA",
      "ECDHE-PSK-NULL-SHA256",
      "ECDHE-PSK-NULL-SHA384",
      "ECDHE-RSA-AES128-GCM-SHA256",
      "ECDHE-RSA-AES128-SHA",
      "ECDHE-RSA-AES128-SHA256",
      "ECDHE-RSA-AES256-SHA",
      "ECDHE-RSA-CAMELLIA128-SHA256",
      "ECDHE-RSA-CAMELLIA256-SHA384",
      "ECDHE-RSA-CHACHA20-POLY1305",
      "ECDHE-RSA-NULL-SHA",
      "NULL-MD5",
      "NULL-SHA",
      "NULL-SHA256",
      "PSK-AES128-CBC-SHA",
      "PSK-AES128-CBC-SHA256",
      "PSK-AES128-CCM",
      "PSK-AES128-CCM8",
      "PSK-AES128-GCM-SHA256",
      "PSK-AES256-CBC-SHA",
      "PSK-AES256-CBC-SHA384",
      "PSK-AES256-CCM",
      "PSK-AES256-CCM8",
      "PSK-AES256-GCM-SHA384",
      "PSK-ARIA128-GCM-SHA256",
      "PSK-ARIA256-GCM-SHA384",
      "PSK-CAMELLIA128-SHA256",
      "PSK-CAMELLIA256-SHA384",
      "PSK-CHACHA20-POLY1305",
      "PSK-NULL-SHA",
      "PSK-NULL-SHA256",
      "PSK-NULL-SHA384",
      "RSA-PSK-AES128-CBC-SHA",
      "RSA-PSK-AES128-CBC-SHA256",
      "RSA-PSK-AES128-GCM-SHA256",
      "RSA-PSK-AES256-CBC-SHA",
      "RSA-PSK-AES256-CBC-SHA384",
      "RSA-PSK-AES256-GCM-SHA384",
      "RSA-PSK-ARIA128-GCM-SHA256",
      "RSA-PSK-ARIA256-GCM-SHA384",
      "RSA-PSK-CAMELLIA128-SHA256",
      "RSA-PSK-CAMELLIA256-SHA384",
      "RSA-PSK-CHACHA20-POLY1305",
      "RSA-PSK-NULL-SHA",
      "RSA-PSK-NULL-SHA256",
      "RSA-PSK-NULL-SHA384",
      "SRP-AES-128-CBC-SHA",
      "SRP-AES-256-CBC-SHA",
      "SRP-DSS-AES-128-CBC-SHA",
      "SRP-DSS-AES-256-CBC-SHA",
      "SRP-RSA-AES-128-CBC-SHA",
      "SRP-RSA-AES-256-CBC-SHA",
      "DES-CBC-MD5",
      "DES-CBC-SHA",
      "DES-CBC3-MD5",
      "DES-CBC3-SHA",
      "DH-DSS-AES128-GCM-SHA256",
      "DH-DSS-AES128-SHA",
      "DH-DSS-AES128-SHA256",
      "DH-DSS-AES256-GCM-SHA384",
      "DH-DSS-AES256-SHA",
      "DH-DSS-AES256-SHA256",
      "DH-DSS-CAMELLIA128-SHA",
      "DH-DSS-CAMELLIA256-SHA",
      "DH-DSS-DES-CBC-SHA",
      "DH-DSS-DES-CBC3-SHA",
      "DH-DSS-SEED-SHA",
      "DH-RSA-AES128-GCM-SHA256",
      "DH-RSA-AES128-SHA",
      "DH-RSA-AES128-SHA256",
      "DH-RSA-AES256-SHA",
      "DH-RSA-AES256-SHA256",
      "DH-RSA-CAMELLIA128-SHA",
      "DH-RSA-CAMELLIA256-SHA",
      "DH-RSA-DES-CBC-SHA",
      "DH-RSA-DES-CBC3-SHA",
      "DH-RSA-SEED-SHA",
      "DHE-DSS-DES-CBC3-SHA",
      "DHE-DSS-RC4-SHA",
      "DHE-DSS-SEED-SHA",
      "DHE-RSA-DES-CBC3-SHA",
      "DHE-RSA-SEED-SHA",
      "ECDH-ECDSA-AES128-GCM-SHA256",
      "ECDH-ECDSA-AES128-SHA",
      "ECDH-ECDSA-AES128-SHA256",
      "ECDH-ECDSA-AES256-SHA",
      "ECDH-ECDSA-DES-CBC3-SHA",
      "ECDH-ECDSA-NULL-SHA",
      "ECDH-ECDSA-RC4-SHA",
      "ECDH-RSA-AES128-GCM-SHA256",
      "ECDH-RSA-AES128-SHA",
      "ECDH-RSA-AES128-SHA256",
      "ECDH-RSA-AES256-SHA",
      "ECDH-RSA-DES-CBC3-SHA",
      "ECDH-RSA-NULL-SHA",
      "ECDH-RSA-RC4-SHA",
      "ECDHE-ECDSA-DES-CBC3-SHA",
      "ECDHE-ECDSA-RC4-SHA",
      "ECDHE-RSA-DES-CBC3-SHA",
      "ECDHE-RSA-RC4-SHA",
      "EDH-DSS-CBC-SHA",
      "EDH-DSS-DES-CBC3-SHA",
      "EDH-RSA-DES-CBC-SHA",
      "EDH-RSA-DES-CBC3-SHA",
      "EXP-DES-CBC-SHA",
      "EXP-EDH-DSS-DES-CBC-SHA",
      "EXP-EDH-RSA-DES-CBC-SHA",
      "EXP-RC2-CBC-MD5",
      "EXP-RC2-MD5",
      "EXP-RC4-MD5",
      "EXP1024-DES-CBC-SHA",
      "EXP1024-DHE-DSS-DES-CBC-SHA",
      "EXP1024-DHE-DSS-RC4-SHA",
      "EXP1024-RC4-SHA",
      "GOST2001-GOST89-GOST89",
      "GOST2001-NULL-GOST94",
      "GOST2012-GOST8912-GOST8912",
      "GOST2012-NULL-GOST12",
      "GOST94-GOST89-GOST89",
      "GOST94-NULL-GOST94",
      "IDEA-CBC-MD5",
      "IDEA-CBC-SHA",
      "PSK-3DES-EDE-CBC-SHA",
      "PSK-RC4-SHA",
      "RC2-CBC-MD5",
      "RC2-MD5",
      "RC4-MD5",
      "RC4-SHA",
      "SEED-SHA"
    ],
    "INTERIM": [
      "AES256-GCM-SHA384",
      "DHE-RSA-AES256-GCM-SHA384",
      "ECDHE-ECDSA-AES256-GCM-SHA384",
      "ECDHE-ECDSA-AES256-SHA384",
      "ECDHE-RSA-AES256-GCM-SHA384",
      "ECDHE-RSA-AES256-SHA384"
    ],
    "NOT RATED (advisory unclear)": [
      "DH-RSA-AES256-GCM-SHA384",
      "ECDH-ECDSA-AES256-GCM-SHA384",
      "ECDH-ECDSA-AES256-SHA384",
      "ECDH-RSA-AES256-GCM-SHA384",
      "ECDH-RSA-AES256-SHA384"
    ]
  },
  "tls12_cipher_suites_go_names": {
    "FAIL": [
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
      "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
      "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
      "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
      "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
      "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
      "TLS_RSA_WITH_AES_128_CBC_SHA",
      "TLS_RSA_WITH_AES_256_CBC_SHA",
      "TLS_RSA_WITH_AES_128_CBC_SHA256",
      "TLS_RSA_WITH_AES_128_GCM_SHA256",
      "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
      "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
      "TLS_RSA_WITH_RC4_128_SHA",
      "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
      "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
      "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
      "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
    ],
    "INTERIM": [
      "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
      "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
      "TLS_RSA_WITH_AES_256_GCM_SHA384"
    ]
  },
  "tls13_cipher_suites": {
    "FAIL": [
      "TLS_AES_128_GCM_SHA256",
      "TLS_CHACHA20_POLY1305_SHA256",
      "TLS_AES_128_CCM_SHA256",
      "TLS_AES_128_CCM_8_SHA256"
    ],
    "PASS": [
      "TLS_AES_256_GCM_SHA384"
    ]
  },
  "tls_oldest_version_allowed": {
    "SSL 3": "FAIL",
    "TLS 1.0": "FAIL",
    "TLS 1.1": "FAIL",
    "TLS 1.2": "INTERIM",
    "TLS 1.3": "PASS"
  }
}
```
<!-- END pqc-classification.json -->

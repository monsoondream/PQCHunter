# 0002 SSH host key rating: implementation plan

## Goal

**Decided (user, 2026-12-05): host key files are shown, not rated.** sshd signs with the private key and ignores a `.pub` file that does not match it. The scanner never opens private keys, so a `.pub` file cannot prove which key the server uses. Each host key row is therefore NOT RATED: it shows the key type and size, what that type is worth under the advisory, and the reason it is not rated. It never changes the verdict or the exit code. The verdicts in the table below keep applying to algorithm names in the `sshd_config` lists, as today.

The text below was written before that decision; where it says a key is "rated", read "shown with what its type is worth".

Rate the host keys an OpenSSH server has, from their public key files, exactly or NOT RATED, never a guess. Today the scanner rates the algorithm lists in `sshd_config` and only lists `HostKey` paths as INFO. So it cannot tell whether the interim option (ECDSA P-384) can really be used: a config may allow `ecdsa-sha2-nistp384` while the only ECDSA key is P-256.

Rating rule (same as all programs): PASS = CNSA 2.0, INTERIM = CNSA 1.0, FAIL = neither.

## Sources

Every fact below was read from these, on 2026-12-05. Links are pinned to a commit or a release tag, never to a branch.

| Source | Used for |
|---|---|
| NSA advisory PP-26-4956, Tables I and II and Action 1 ([link](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)) | Verdicts |
| CNSA 2.0 FAQ, as quoted by the user: "compliant devices should be using either Curve P-384, RSA with at least a 3072-bit modulus, or an NSA-approved alternative" | Confirms the fallbacks; does not name P-521 |
| OpenSSH source at commit [`ad8bbb1`](https://github.com/openssh/openssh-portable/tree/ad8bbb13034a59bc04c2f68c4717ca782dbc7cc0) (2026-12-05) and release tags `V_7_4_P1` to `V_10_6_P2` | Everything about OpenSSH |

## What OpenSSH does (checked in the source)

### Signature algorithms with ML-DSA

| Name | Since | On by default? | Source |
|---|---|---|---|
| `ssh-mldsa44-ed25519`, `ssh-mldsa44-ed25519-cert` (ML-DSA-44 + Ed25519 composite) | key type in 10.4 | Yes, from 10.6 (`myproposal.h`) | `ssh-mldsa-eddsa.c` |
| `ssh-mldsa87-p384`, `ssh-mldsa87-p384-cert` (ML-DSA-87 + ECDSA P-384 composite, `draft-ietf-sshm-composite-sigs-01`) | commit [`fc6f265`](https://github.com/openssh/openssh-portable/commit/fc6f265) (2026-12-05), in no release yet | No ("Not yet enabled by default") | `ssh-mldsa-ecdsa.c` |

The second name is one day old and comes from an IETF draft at version `-01`: it may still change before a release.

There is no ML-KEM-1024 key exchange in OpenSSH. `kex.h` has `mlkem768x25519-sha256` and `mlkem768nistp256-sha256` only.

### Default key made by `ssh-keygen`

| Version | Default type |
|---|---|
| up to 10.6p2 (latest release) | Ed25519 (ECDSA default size P-256) |
| after commit [`5b63da2`](https://github.com/openssh/openssh-portable/commit/5b63da24d393ec5f08ec4371e09b692fc86587a8) (2026-12-03), in no release yet | ECDSA P-384 |

### Default host key files when no `HostKey` line is set (`servconf.c`)

| Version | Files tried, in `/etc/ssh/` |
|---|---|
| 7.4 | `ssh_host_rsa_key`, `ssh_host_dsa_key`, `ssh_host_ecdsa_key`, `ssh_host_ed25519_key` |
| 8.0 to 9.6 | rsa, ecdsa, ed25519, xmss |
| 10.3 | rsa, ecdsa, ed25519 |
| 10.4 to 10.6p2 | rsa, ecdsa, ed25519, `ssh_host_mldsa44_ed25519_key` |
| commit `ad8bbb1` | the above plus `ssh_host_mldsa87_p384_key` |

The list depends on the version (and the man page at `ad8bbb1` lists four files where the code has five: the code wins). The versions between these tags are still to check.

It also depends on **how OpenSSH was built**: ML-DSA key types exist only when the build has `USE_MLDSA` (and `WITH_OPENSSL` for the ML-DSA-87 one), see `sshkey.c` and `defines.h`. Distributions also patch OpenSSH (for example FIPS mode on the RHEL family changes the lists). So facts taken from upstream tags are not always true for a distribution's build.

### How sshd loads a host key (`sshd.c`, `authfile.c`)

1. `HostKey` may name a private key file or a public key file (the private key is then held by an agent).
2. The public key is read from the named file itself or from `<file>.pub`.
3. **If the `.pub` does not match the private key, sshd ignores the `.pub`** and uses the public half of the private key.
4. An RSA key smaller than `RequiredRSASize` (default 1024) is not loaded.
5. `HostKeyAlgorithms` "restricts which of the keys are actually used". A loaded key whose algorithms are all left out of that list is never offered.
6. **The command line wins over the file.** `sshd -h <file>` adds a host key, `-o Option=value` sets any option before the file is read (the first value wins), and `-f` names another config file (`sshd.c`). Service unit files use these; RHEL 8 passes its crypto policy this way.
7. In a public key file, sshd skips empty lines and lines starting with `#`, skips leading spaces, and stops at a line that starts a private key (`-----BEGIN` or `SSH PRIVATE KEY FILE`). The first key line is used (`authfile.c`).
8. The size of an RSA key is the number of bits of its modulus (`BN_num_bits`), not the number of bytes stored.

### OpenSSH versions on the test images

Checked on 2026-12-05 by installing the OpenSSH server package in each container (`sshd -V`, `ssh-keygen -l` on the keys the package makes).

| Image | OpenSSH | Host keys the package makes |
|---|---|---|
| RHEL UBI 8 | 8.0p1 | RSA 3072, ECDSA P-256, Ed25519 (and DSA 1024 when `ssh-keygen -A` is run) |
| Rocky Linux 8 | 8.0p1 | RSA 3072, ECDSA P-256, Ed25519 (and DSA 1024 when `ssh-keygen -A` is run) |
| CentOS Stream 8 | 8.0p1 | RSA 3072, ECDSA P-256, Ed25519 (and DSA 1024 when `ssh-keygen -A` is run) |
| Debian 11 | 8.4p1 | RSA 3072, ECDSA P-256, Ed25519 |
| Ubuntu 22.04 | 8.9p1 | RSA 3072, ECDSA P-256, Ed25519 |
| Debian 12 | 9.2p1 | RSA 3072, ECDSA P-256, Ed25519 |
| Ubuntu 24.04 | 9.6p1 | RSA 3072, ECDSA P-256, Ed25519 |
| RHEL UBI 9 and 10, Rocky 9 and 10, CentOS Stream 9 and 10 | 9.9p1 | RSA 3072, ECDSA P-256, Ed25519 |
| Debian 13 | 10.0p2 | RSA 3072, ECDSA P-256, Ed25519 |
| Ubuntu 26.04 | 10.2p1 | RSA 3072, ECDSA P-256, Ed25519 |
| Ubuntu 26.10 | 10.5p1 | RSA 3072, ECDSA P-256, Ed25519 |
| Kali rolling, Arch | 10.6p2 | RSA 3072, ECDSA P-256, Ed25519, ML-DSA-44 + Ed25519 |

What this shows:

- The lowest version is **8.0** (the RHEL 8 family).
- **No image makes a P-384 key.** On a stock install the only CNSA 1.0 host key is the 3072-bit RSA key.
- Kali and Arch already make the `ssh-mldsa44-ed25519` key (FAIL).
- **Every unit file passes options through variables**: Debian and Ubuntu use `sshd -D $SSHD_OPTS` with `/etc/default/ssh`; the RHEL family uses `sshd -D $OPTIONS` with `/etc/sysconfig/sshd`, and RHEL 8 adds `$CRYPTO_POLICY` from `/etc/crypto-policies/back-ends/opensshserver.config`; Arch uses plain `sshd -D`. So reading the unit file means reading those variable files too (rule 11).

### Seen on a real system

Ubuntu 24.04 (OpenSSH 9.6), fresh install: `HostKey` is commented out; `/etc/ssh/` holds `ssh_host_ecdsa_key.pub` (`ecdsa-sha2-nistp256`), `ssh_host_ed25519_key.pub` (`ssh-ed25519`) and `ssh_host_rsa_key.pub` (`ssh-rsa`, 3072 bits), all world-readable. There is no P-384 key.

## Verdict per key type

For a name in a list (`HostKeyAlgorithms` and the like) this is the verdict. For a host key file it is the "worth" text shown in the NOT RATED row, for example: "ECDSA P-384 public key file. This type is CNSA 1.0 (INTERIM). Not rated: the private key was not opened, so it is not proven the server uses this key."

The key type is the first word of the public key file and must equal the type inside the key data. RSA size is the real bit count of the modulus: the stored number often starts with a zero byte (a 3072-bit modulus takes 385 bytes), so counting bytes would be wrong.

| Key (from the `.pub`) | Verdict | Why | Status |
|---|---|---|---|
| `ecdsa-sha2-nistp384` | INTERIM | ECDSA P-384, Table II | In the table today |
| `ssh-rsa`, modulus 3072 bits or more | INTERIM when the effective list allows only `rsa-sha2-512` for it; FAIL when it allows `rsa-sha2-256` or `ssh-rsa` (SHA-256, SHA-1) | RSA 3072+, Table II; the hash is chosen by the list, not the key | Proposed |
| `ssh-rsa`, modulus under 3072 bits | FAIL | Table II needs 3072 | Proposed |
| `ecdsa-sha2-nistp521` | NOT RATED | Table II and the FAQ name P-384 only; Action 1 does not flag P-521 | **Approved** (user, 2026-12-05: "not rated") |
| `ecdsa-sha2-nistp256`, `ssh-ed25519`, `ssh-dss`, `sk-*` forms | FAIL | Action 1 | In the table today |
| `ssh-mldsa44-ed25519` | FAIL | ML-DSA-44 is not ML-DSA-87 (Table I) and EdDSA is flagged (Action 1): neither half is approved. Same reasoning as `mlkem768x25519-sha256` | Proposed |
| `ssh-mldsa87-p384`, `ssh-mldsa87-p384-cert` | INTERIM | A composite of ML-DSA-87 (Table I) and ECDSA P-384 (Table II), hashed with SHA-512. Both halves are approved, but the advisory does not say whether a composite counts as CNSA 2.0. Rated like the P-384 + ML-KEM-1024 hybrid key exchange | **Approved** (user, 2026-12-05: "INTERIM (and add the confusions if any in the reports/detection)") |
| `ssh-xmss@openssh.com` | NOT RATED | XMSS is approved for firmware and software signing only (Table I); the advisory does not cover it as an SSH host key | Proposed |
| any other first word | NOT RATED | Not in the checked list | Rule that exists |

No OpenSSH host key can be PASS: there is no plain ML-DSA-87 key type, and the composite is INTERIM.

### What the report says about `ssh-mldsa87-p384`, so it is not misread

Every finding with this name (in a list or as a host key) carries these points:

1. **It is not a CNSA 2.0 pass, despite "mldsa87" in the name.** It is INTERIM: the advisory lists ML-DSA-87 (Table I) and ECDSA P-384 (Table II) but does not say what a composite of the two counts as.
2. **It is not the same as `ssh-mldsa44-ed25519`.** That one (on by default from OpenSSH 10.6) uses ML-DSA-44 and Ed25519, neither approved: FAIL. The two names look alike; the finding names the other one.
3. **It is new and may change.** It comes from an IETF draft (`draft-ietf-sshm-composite-sigs-01`) and OpenSSH development code (commit `fc6f265`, 2026-12-05), is in no release and is off by default. The name or format may change before a release.
4. **A name in a list does not mean the server can use it.** The OpenSSH build must support it (it is a build option) and a host key of that type must exist. With host key reading, the finding says whether such a key was found.
5. **It does not make the connection quantum-safe.** Key exchange decides that, and OpenSSH has no ML-KEM-1024 key exchange.

The report file gets the same facts as properties (composite parts, source, "advisory does not decide"), so tools can filter on them.

## Rules that keep the verdict exact

1. **A key is rated only when it is known to be used.** The key's algorithms must be in the effective `HostKeyAlgorithms` list. If that list is not set, sshd's built-in list applies, which depends on the version and the build: the key is then NOT RATED, with its type and size shown, unless every covered version and build option treats that key type the same way (per-version lists in the pack, as with Postfix).
2. **A key left out by the list is INFO "not used"**, not a verdict.
3. **What the `.pub` says is not proof of what sshd serves** (step 3 above). The private key is never opened. So every host key row is NOT RATED and says why (user, 2026-12-05: option A).
4. **Default files** (no `HostKey` line): a file is checked only if every covered version and build tries it. A file only some try (dsa, xmss, mldsa) is NOT RATED with the reason. This needs the lowest OpenSSH version covered (open question).
5. **Missing or unreadable `.pub`**: INFO with the reason. With `--root`, paths stay inside the image (same path rules as today).
6. **Private key files are never opened.** Only `<HostKey>.pub` is read, and the `HostKey` file itself only when its name ends in `.pub` (the agent case). If a file that should hold a public key starts a private key instead, reading stops at that line, the row is NOT RATED, and nothing from the file is reported.
7. **A broken file** (first word and inner type differ, bad base64, no key line): NOT RATED. The file is parsed the way sshd parses it (comment and empty lines skipped, first key line used).
8. **RSA under `RequiredRSASize`**: sshd does not load it: INFO "not used".
9. **Only the type and the size go into the report.** No key data, no fingerprint, no comment field (it often holds user and host names).
10. **Summary note**: when the effective list allows `ecdsa-sha2-nistp384` but no P-384 host key is found, say so. It is a note, not a verdict.
11. **Command-line options.** Where the image or system has an sshd service unit file, it is read as a file (never run), together with the variable files it names (`/etc/default/ssh`, `/etc/sysconfig/sshd`, the RHEL 8 crypto-policy file). They are read only to see **whether** options are added, never to follow them: if the service starts sshd with any option that can change keys or lists (`-o`, `-h`, `-f`, directly or through a variable that is not empty), or if this cannot be told exactly, the host keys and the lists are NOT RATED with that reason (user, 2026-12-05: "not rated"). When the variables are empty or not set, nothing is added and rating goes on. With no unit file found (a folder scan, a named `sshd_config`), findings say they rest on the config file alone. On the RHEL 8 family the crypto policy is always passed this way, so host keys there are NOT RATED.
12. **Host certificates.** A `HostCertificate` line gets a NOT RATED row: the server also offers certificate algorithms, and the certificate and its CA key are not checked by this feature.
13. **Only regular files, read once, with a size limit.** A FIFO, device, folder or link loop is never opened for reading; a file over the limit (a few KB covers the largest key type) is not read. Each gives INFO with the reason and the scan goes on. A file that changes during the scan is read once; what was read is what is reported.

## Post-quantum notes for the report

- **Key exchange matters most.** Traffic recorded today can be decrypted later once key exchange is broken; a host key signature cannot be attacked after the session. OpenSSH has no ML-KEM-1024 key exchange, so no OpenSSH key exchange can be PASS, whatever the host keys are. The summary says this, so a good host key result is not read as "this server is quantum-safe".
- **The fix advice is updated.** It says today "ML-DSA-87 once the SSH software supports it". It will name what exists: ECDSA P-384 or RSA 3072+ as the CNSA 1.0 step, and that OpenSSH's development code has an ML-DSA-87 + P-384 composite (`ssh-mldsa87-p384`), unreleased and off by default, which is also INTERIM. The CNSA 2.0 target stays plain ML-DSA-87, which OpenSSH does not have.
- `ssh-mldsa44-ed25519` is on by default from 10.6. It resists quantum attack but is FAIL under the advisory (ML-DSA-44, EdDSA); the finding says both facts.

## Design

The user asked whether this is handled by adding to `crates/pqchunter-rulepack/rules/vendors/openssh.toml`. Yes for the facts; a small piece of code is still needed, because a rule entry cannot open a second file and read a key from it.

### Rule pack (`crates/pqchunter-rulepack/rules/vendors/openssh.toml`, schema v2, `layout = "openssh"`)

Facts only, each with a pinned source link:

- default host key files per release range;
- built-in `HostKeyAlgorithms` list per release range (for rule 1);
- where the public key is (`<file>.pub`; the `HostKey` file itself only when its name ends in `.pub`);
- the key type names OpenSSH writes, per release range;
- `[[samples]]`: small configs with public keys and the expected rows, tested on every build.

Verdicts stay in the built-in tables, never in the pack.

### Code

- A small public key reader: first word, base64 body, inner type, RSA modulus size (RFC 4253 section 6.6), ECDSA curve name (RFC 5656). No new dependency.
- The existing `sshd_config` reader already finds the effective `HostKey`, `HostKeyAlgorithms` and `RequiredRSASize` values with `Include` and `Match` handled; it is reused, not rewritten.
- New names in the signature table: `ssh-mldsa44-ed25519(-cert)`, `ssh-mldsa87-p384(-cert)`, and `mlkem768nistp256-sha256` for key exchange (ML-KEM-768 and P-256: FAIL).
- Low complexity: small functions, no copies of file text.

### One place for each thing

| Thing | Only place |
|---|---|
| Reading `sshd_config` (`Include`, `Match`, first value wins) | the existing reader |
| Facts that change with releases (default files, built-in lists, key type names, unit file places) | `openssh.toml` |
| Verdicts and advice | the built-in tables |
| Reading a public key | the new key reader |

The v1 pack's rows (`openssh.kex.pqc`, `openssh.ciphers.weak`) repeat what the built-in reader already rates; they are removed with the move to v2. Key type names are not repeated in code and pack: the pack lists which names a release writes, the table says what each name is worth.

### Efficiency

Each public key file is read once, with a size limit. Only the fields needed are decoded: the inner type, the curve name for ECDSA, the modulus length and first byte for RSA. Lookups are table lookups; no regex, no new dependency.

### To settle in step 1 (before any code)

- Which code reads `sshd_config` on a whole-system scan today (the built-in reader, the v1 pack, or both), and how double rows are avoided when the pack becomes v2.
- Where the layout lives: `pqchunter-rulepack` and `pqchunter-configs` both depend only on `pqchunter-core` today, so one can use the other without a cycle; pick the direction that adds the least.
- That removing the v1 pack's rows loses no finding (compare reports before and after on the 18 images).
- Where each distribution puts the sshd unit file and how it passes options (checked in containers).
- Which facts differ between upstream OpenSSH and the distribution builds on the 18 images (`ssh -Q HostKeyAlgorithms` and `sshd -T` run inside the test containers only, compared with the pack).

## Not in this feature

- `AuthorizedKeysFile` and `TrustedUserCAKeys` keys: per-user files, many more ways to be wrong. Later.
- `HostCertificate` files. Later.
- `ssh_config` (client): stays not rated.
- Running `sshd -T` or `ssh-keygen`: never; no host program is run.

## Questions for the user (all answered)

1. ~~`ssh-mldsa87-p384`~~ **Answered: INTERIM**, with the points above stated in the report.
2. ~~Mismatched `.pub`~~ **Answered: host keys are NOT RATED** (option A); type, size and worth are shown.
3. ~~Lowest OpenSSH version covered~~ **Answered: 8.0** (user, 2026-12-05: use the versions of the test images). All 18 images have reported; the lowest is 8.0p1. From 8.0 on, `servconf.c` has no DSA default file.
4. ~~P-521~~ **Answered: NOT RATED.**
5. ~~Command-line options~~ **Answered: NOT RATED** whenever the service adds options (rule 11).

## Tests

1. Unit tests for the key reader: each key type; RSA moduli of 3071, 3072 and 3073 bits, with and without the leading zero byte; first word and inner type that differ; bad base64; comment and empty lines; CRLF line ends; a private key where a public key is expected (nothing from it reported).
2. Unit tests for every rule above, with small inline configs: a key left out by the list (INFO), the list not set, `RequiredRSASize`, a `HostKey` that names a `.pub`, a `HostCertificate` line, default files, a unit file with `-o` and `-h`.
3. Failure tests: the `.pub` is a FIFO, a folder, a link loop, a link out of `--root`, unreadable, over the size limit, or missing. Each must give its INFO row, never hang and never stop the scan.
4. Pack samples, checked on every build.
5. End-to-end test with a disk image (`--root`).
6. A fuzz target for the key reader, which also checks that no key data reaches the report; `scripts/fuzz.sh 60`.
7. `scripts/distro-check.sh` on the 18 images with both release builds. Besides the default keys, the test container makes a P-384 key, RSA 2048 and 4096 keys and, where its OpenSSH is 10.6 or newer, an ML-DSA key. Types and sizes are compared with `ssh-keygen -l -f`, run inside the test container only.
8. All checks from `AGENTS.md`.

## Steps

| # | Step | Done when |
|---|------|-----------|
| 1 | Settle the wiring questions; check `servconf.c` and `myproposal.h` at every release from the floor up; check unit files and distribution builds in containers | Facts table complete, each with a tag link or a container test |
| 2 | User answers the open questions | Answers recorded |
| 3 | Key reader with tests and fuzz target | Tests pass |
| 4 | `openssh.toml` v2 with facts and samples; new table names | Pack loads; samples pass |
| 5 | Rating rules, summary note, updated advice text | Unit and failure tests pass |
| 6 | Wire discovery (whole system, `--root`, named file) | End-to-end test passes |
| 7 | Distro check on 18 images | Matches `ssh-keygen -l` everywhere |
| 8 | Usage guide, classification guide tables | Docs updated |
| 9 | Full checks, fold into "PQCHunter 0.0.1" | All green |

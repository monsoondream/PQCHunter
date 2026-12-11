# Using PQCHunter

## Scan

```sh
# Everything this build supports, on this machine
pqchunter-cli --output host.cdx.json all

# One collector at a time
pqchunter-cli --output certs.cdx.json certs /etc/ssl/certs
pqchunter-cli --output nginx.cdx.json nginx /etc/nginx/nginx.conf
pqchunter-cli --output bin.cdx.json binary /usr/sbin/sshd
pqchunter-cli --output envoy.cdx.json rulepack /etc/envoy/envoy.yaml
```

**Rule packs.** The shipped rule packs are built into the program, so `all` and `rulepack` use them with no extra option. `--rules-dir <folder>` uses the packs in that folder instead (and only those), for example your own changed copies. A folder that does not exist (or holds no `*.toml` pack) is an error: `all` and `rulepack` stop with exit code 2 before scanning anything, so a scan never looks finished without the rules you asked for. The installer also puts a copy of the shipped packs in `~/.local/share/pqchunter/rules/vendors` (as root: `/usr/local/share/pqchunter/rules/vendors`) to read or change.

**OpenSSH facts.** OpenSSH's files are read by the built-in OpenSSH reader, but every fact it uses that changes with OpenSSH releases or distributions is in the rule pack `openssh.toml`: the keywords and their old names, where `sshd_config` is, the host key files sshd tries, the public key types, where systemd keeps the sshd service and what sshd's options change, and the notes said with some algorithm names. Following a new release that only changes these is an edit of that file. What each algorithm name is worth stays in the program: a name it does not know is NOT RATED, and no rule pack can make one PASS or INTERIM. With `--rules-dir`, an `openssh.toml` in the folder is used in place of the shipped one; a folder without one uses the shipped facts. Such a copy may add facts (a keyword, key type, file place or service name) and change texts, but it must keep every setting, file place, keyword, service name and option letter of the shipped one; a copy that drops or changes one is refused as a rule pack error, so it can never hide a setting. **After an upgrade**, a copy you keep yourself (for example in a CI job) is refused if the new release added an OpenSSH fact: copy the new `openssh.toml` again and make your changes to it. The installer replaces its own copy (`rules/` in its data folder) on every install, so that one always matches; changes made inside it are lost.

Without `--output`, the CBOM is printed to the screen.

With `--output`, the report is first written to `OUT.<number>.part` next to `OUT` and renamed to `OUT` only when complete, so the folder must be writable and a failed run never leaves half a report. A new `OUT` is readable by you only (mode 600 on Linux and macOS); an existing `OUT` keeps its permissions. A device, a pipe, or `/dev/stdout`, `/dev/stderr`, `/dev/fd/N` and `/proc/self/fd/N` are written straight (at the end of what is there).

### Folders and files with any name

```sh
# Walk a folder (a mounted disk image, a NAS or NFS share, a copied /etc ...)
pqchunter-cli --output tree.cdx.json all --max-depth 12 --path /mnt/image/etc
```

- **An nginx file scanned on its own.** Scan the main `nginx.conf` when you can: PQCHunter reads the files it includes, and the result is exact. A site file (a `server { }` block at the top, as in `sites-available`) or a snippet (settings outside any block) can also be scanned alone, for example `pqchunter-cli nginx /etc/nginx/sites-available/example`. It is then rated as written, and each row says so: the result assumes that no `ssl_conf_command` line in the main file changes the setting, and, for a cipher list in a server that does not set `ssl_protocols` itself, that the main file does not allow TLS 1.3 only. Settings the file does not have (they come from the main file or from nginx's defaults) are not reported, so a clean result for one site file does not mean the server is clean. A file that nginx does not load, such as a disabled site, is rated too. An `include` with a relative path is looked up next to the scanned file, not in nginx's own folder (`/etc/nginx`); when it is not found there, the file is NOT RATED as incomplete, which is the usual case for a Debian site file that includes `snippets/...`. In a folder scan, a site file that a scanned main file includes is reported once, through the main file.
- **Files are recognised by their content, not their name.** A file is read as nginx, PostgreSQL, OpenSSH, OpenSSL, MySQL / MariaDB, Docker, Kubernetes or a certificate only when its whole start (up to 64 KiB) follows that program's rules and holds at least one setting only that program uses. `web1.conf`, `db.settings` or `server-options` are found like `nginx.conf`.
- **A file that only partly fits** (lines of several programs pasted together, a damaged file) is listed as **not scanned**, with the reason. It is never rated, because no program would read it as it is.
- **An included file is rated once**, as part of the file that includes it, because on its own it would lack the settings around it.
- **Built for network disks:** folders are listed on several threads, file types come from the folder listing, and each file is opened once with one size check and one read of at most 64 KiB. Files over 16 MiB are not read. Snapshot copies and recycle bins (`.snapshot`, `.zfs`, `.snap`, `#recycle`, `@eaDir`, `$RECYCLE.BIN`), version-control data (`.git`, `.hg`, `.svn`) and `/proc`, `/sys`, `/dev` are skipped. Folders that cannot be listed are reported.

| Option | Meaning |
|---|---|
| `--max-depth <n>` | How deep to walk (default 4) |
| `--jobs <n>` | Folders listed and files read at the same time (default: 2 × CPUs, 4 to 16). Raise it for slow network disks |
| `--one-file-system` | Stay on the start folder's disk; do not go into other mounted disks |

### Network scans (a CycloneDX file)

```sh
pqchunter-cli --target "network 192.0.2.0/24" --output rated.cdx.json all --path scan.cbom.json
```

A CycloneDX file named with `all --path` is read as a list of network services, for example one made from an nmap scan by the `nmap-to-cbom` converter. Every SSH and TLS item and certificate in it is rated with the same rules as configuration files, and each service gets its own line in the Programs list. TLS facts seen on the network are only ever FAIL or NOT RATED, because a scan cannot see everything a server accepts. `--path` can be given more than once, and CBOM files and other files can be scanned in one run.

How to scan, which nmap command to run, what each verdict means for scanned facts, and the file format other tools can write: [network scan guide](network-scan.md).

### Live OpenSSL check

```sh
# Only the live check
pqchunter-cli openssl-live
```

`openssl-live` takes no path or option: it checks only this system's own library and its own configuration. To scan OpenSSL configuration files in a folder (for example copies from other machines), use `all --path <folder>`; those files are read without the library, and this machine's live results are not used for them.

When `all` scans the running system (no `--path`, or `--path /`), or any scan finds an OpenSSL configuration file, PQCHunter also asks the system's own OpenSSL library what a program gets when it sets no TLS settings of its own. OpenSSL reads its own `openssl.cnf`, so words such as `DEFAULT:@SECLEVEL=2` are expanded by the exact build installed. A default client and a default server are checked separately, because some settings apply to servers only:

- **oldest TLS version** a connection can use;
- **cipher suites** for TLS 1.2 and older, and for TLS 1.3, after OpenSSL removes those its versions or security level rule out;
- **key exchange groups**: what a client offers, and what a server accepts.

Each is rated with the same tables as configuration files. The report names the library file and its version.

- The check runs in a separate copy of PQCHunter with an empty environment, so `OPENSSL_CONF` or `LD_PRELOAD` in your shell does not change the answer, and a crash or hang in the library cannot stop the scan (it is stopped after 20 seconds and reported).
- Only the system's `libssl.so.4`, `libssl.so.3` or `libssl.so.1.1` is loaded, through the normal library search. A library inside a scanned folder or disk image is never loaded.
- Programs that set their own TLS values, start with another `OPENSSL_CONF`, or carry their own copy of OpenSSL are not covered; their own configuration files are rated as usual.
- It is in the `full` build only (it needs a build that can load libraries).

#### Lines of `openssl.cnf`

Each TLS line of an OpenSSL configuration file (`CipherString`, `Ciphersuites`, `Groups`, `MinProtocol` and the like) gets its own finding.

- **The system's own file** (the one the live check found, or a file it includes): PQCHunter reads the file the way OpenSSL does and checks that the result matches the settings the library itself stored. If they match, each line says which contexts (client, server) really use it and is rated by what those contexts get. A line OpenSSL refuses, skips because a later line has the same name, or never reaches (some versions stop at the first refused line) is INFO with the reason. If the two readings differ, every line is NOT RATED.
- **Any other file** (a copy, a disk image, another machine's file): the library that would read it is unknown. A line whose own value is FAIL by the tables stays FAIL. Lines that choose no algorithm (`MaxProtocol`, a DTLS version, `ECDHParameters = automatic`, certificate settings) and lines replaced by a later one or never reached are INFO. Every other TLS line is NOT RATED, because whether OpenSSL applies it depends on its version. This machine's live results are not added to the report of such a file.
- Lines the scanner cannot follow exactly (a relative `.include`, `$variables`, quotes, a line with no `=`) make the file's lines NOT RATED.
- Signature algorithm lines are NOT RATED: there is no checked table for them yet.
- Only TLS lines are read into the report. Other sections, which can hold passwords, are never written out.

#### Scanning a disk image: `--root`

```sh
pqchunter-cli --root /mnt/image configs /mnt/image/etc/ssh/sshd_config
```

Configuration files often include other files by absolute path (`Include /etc/ssh/sshd_config.d/*.conf`). Without `--root`, such a path is read from this machine. With `--root <folder>`, it is read inside that folder instead, so the image's own included files are used. With `--root`, the live OpenSSL check does not run, since the files do not belong to this machine. `all` with `--root` and no paths scans the root folder.

`binary` reads one program file at a time and gives **INFO** items only: which algorithm identifiers (OIDs) are in the file. It never gives a verdict, because an identifier in a file does not show that the program uses the algorithm.

| Option | Meaning |
|---|---|
| `--output <file>` | Write the CycloneDX 1.6 CBOM to this file |
| `--target <name>` | Name of the scanned device in the report (default `endpoint-host`) |
| `--brief` | Print only the result line on stderr, not the findings |
| `--no-live-openssl` | Do not run the live OpenSSL check |
| `-V`, `--version` | Print the name and version, then stop |
| `--root <folder>` | Read absolute include paths inside this folder (a mounted disk image); turns off the live check |
| `--relaxed-policy` | Accepted for old scripts; it changes nothing |

Subcommands: `all`, `openssl-live`, `rulepack`, `binary`, `certs`, `docker`, `k8s`, `nginx`, `postgres`, `configs`. Run `pqchunter-cli` with no arguments to see them all. A subcommand is only available if its feature was compiled in.

Scanning system folders needs read access, so run as root (or Administrator) for a full picture. PQCHunter never reads private keys and never writes passwords or keys to the report.

## Read the results

The findings are printed on stderr (the CBOM goes to stdout or `--output`). Each one says what was found, where, why, which advisory lines it rests on, and how to fix it:

```text
[HIGH] FAIL ssl_ecdh_curve X25519:secp384r1
    at: /etc/nginx/nginx.conf:5
    why: FAIL: a key exchange that neither CNSA 2.0 nor CNSA 1.0 approves is offered. Decided by: x25519. ...
    advisory: Action 1: "algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 ..."
    advisory: Action 2: "Removing all weaker elliptic-curve and deprecated DH options ..."
    fix, CNSA 2.0 target: ML-KEM-1024 (Table I); a hybrid only as RFC 10024 specifies (Action 2).
    fix, interim (CNSA 1.0): ECDH P-384, or DH / RSA with at least a 3072-bit modulus (Table II; Actions 2 and 6).
```

**Colour.** On a terminal the verdict words are in colour: FAIL red, NOT RATED and NOT SCANNED magenta, INTERIM yellow, PASS green. Only the words PQCHunter writes itself get colour (`[HIGH] FAIL`, the status in the program list, the word after `Result:`); text read from files never does. Colour is off when stderr goes to a file or a pipe (CI logs, `2> report.txt`), when `NO_COLOR` is set to any non-empty value (see no-color.org), or when `TERM=dumb`. Without colour the text is the same, byte for byte. On Windows 10 and later the console's colour mode is turned on for the run; an old console that refuses gets plain text.

Text read from files (names, paths, certificate subjects) is shown with control characters and the 12 Unicode text-direction characters escaped (e.g. `\u{202e}`), so a file cannot fake a line or make a name read differently on screen.

A finding that is the same at several places (same verdict, value, reason, advisory and fix; for example one web server scanned on two addresses) is shown once, with one `at:` line per place. The CBOM still holds one entry per place.

A certificate file with more than 3 certificates is shown as counts (e.g. `29 x FAIL: RSA with SHA-256`). How each value is rated, with the full tables: [PQC-classification-method.md](PQC-classification-method.md).

Each finding in the CBOM has these properties:

| Property | Meaning |
|---|---|
| `pqchunter:verdict` | `pass` (CNSA 2.0), `interim` (CNSA 1.0), `fail` (neither), `not-rated` (found, cannot be rated exactly) or `info` (inventory only) |
| `pqchunter:advisory_0`, `_1`, … | The advisory lines the verdict rests on, quoted |
| `pqchunter:fix_target` / `pqchunter:fix_interim` | The CNSA 2.0 target, and the CNSA 1.0 step (FAIL only) |
| `pqchunter:best_offered` | For lists of options: the best one offered, when it is better than the verdict |
| `pqchunter:policy_compliant` | `true` only for PASS; left out for INFO and NOT RATED |
| `pqchunter:quantum_security_level` | Strength of the algorithm found (0 = classical, 1–5 = NIST level); left out for INFO and NOT RATED |
| `pqchunter:risk_category` | Which kind of fix is needed (`classical-interim` for INTERIM); left out for INFO and NOT RATED |

## Certificates: how the signer is found

A certificate's signature is only as strong as the **signer's key**, and that key is in a different certificate: the issuer's. To rate the signature, the scanner looks for the issuer in this order, and uses a certificate only if **its key checks the signature** (so the result is exact on any machine):

1. the certificates in the same scanned file or folder;
2. files and folders given with `--ca-path <file|dir>` (can be repeated), and the other certificate files named in the same command;
3. the system trust store: `SSL_CERT_FILE` and `SSL_CERT_DIR` (as OpenSSL reads them), else the usual bundle file of the system (for example `/etc/ssl/certs/ca-certificates.crt` on Debian and Ubuntu, `/etc/pki/tls/certs/ca-bundle.crt` on RHEL). Turn this off with `--no-system-ca`.

Issuers found in 2 or 3 are named in the finding (`by the issuer's key, from <file>`) but are not findings themselves.

If no issuer is found, the certificate is **NOT RATED** and the finding says what is known: a classical signature (RSA, ECDSA) is CNSA 1.0 at best, so the certificate **cannot be PASS**. It is INTERIM if the issuer's key is RSA-3072 or larger or EC P-384, and FAIL if weaker. A FAIL key or a weak hash (SHA-256 or older) is still rated FAIL without the issuer.

Typical cases:

```sh
pqchunter-cli certs /etc/nginx/ssl/fullchain.pem                 # server + middle certificate; the root comes from the system store
pqchunter-cli certs cert.pem chain.pem                            # one pool: chain.pem rates cert.pem
pqchunter-cli --ca-path /etc/pki/private-ca.pem certs server.pem  # a private CA that is not in the system store
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything rated is PASS, or nothing was rated. The last line then says `NOTHING RATED`, which is **not** a pass |
| 1 | At least one finding is FAIL |
| 2 | The scan could not run, or nothing was scanned: wrong usage, rule packs could not be loaded, no path could be scanned, or the report could not be written |
| 3 | No FAIL and no NOT RATED; the worst finding is INTERIM (CNSA 1.0) |
| 4 | No FAIL, but a crypto setting was found that cannot be rated exactly: a person must look at it |

**For CI pipelines:** treat exit code 4 as **not passed**. It means "a setting was found that this scan cannot rate exactly", and the `[CHECK]` lines on stderr say why and what to add. For certificates, the usual cause is a missing issuer: scan the chain file too, or add `--ca-path` (see above). If your gate is "CNSA 2.0 only", a NOT RATED certificate with a classical signature can be read as not compliant, because it cannot be PASS.

INFO items never change the exit code. Paths that cannot be scanned do not stop the scan: each gets a `[CHECK] NOT SCANNED` note on stderr with the reason (no such file or folder, not a regular file such as a pipe or device, the file is empty, cannot be read, larger than 16 MiB, or a content no reader takes), is listed in the report (`pqchunter:error_*`), and is counted in the last line on stderr, e.g. `Result: PASS (exit code 0); 2 NOT SCANNED note(s), see pqchunter:error_* in the report`. One note can stand for many items, so the count is of notes, not paths.

Order when several apply: 2 > 1 > 4 > 3 > 0.

## Programs found

After the findings, a short list shows each program the scan read, with its result (worked out the same way as the exit code), the number of results per verdict, and its files. A program that was read but has nothing rated says `NOTHING RATED`, never PASS:

```text
Programs:
  nginx: FAIL (1 FAIL); /etc/nginx/nginx.conf
  OpenSSH server: NOT RATED (5 NOT RATED, 4 INFO); /etc/ssh/sshd_config
  PostgreSQL: NOT RATED (4 NOT RATED, 2 INFO); /etc/postgresql/16/main/postgresql.conf and 1 more file(s)
Found, not checked (no reader or rule pack for them ran in this scan):
  Dovecot: /etc/dovecot/dovecot.conf
```

On a scan of the whole system (or of a disk image with `--root`), **Found, not checked** lists known programs with cryptography settings whose standard file is on disk, but that no reader or rule pack read, for example Dovecot, Apache or Java. They do not change the exit code; the last line counts them, e.g. `Result: PASS (exit code 0); 1 program(s) were found but not checked`. The same lines are in the CBOM as properties of the scanned system (`pqchunter:program_N`, `pqchunter:not_checked_N`). `--brief` shows only the last line.

## OpenSSH server

The server's `sshd_config` is read with its includes, the way sshd reads it: the first value of each keyword wins, and lines in `Match` blocks apply only to some connections. Each algorithm list is rated; a list that is not set uses sshd's built-in list, which depends on its version and build, so it is NOT RATED.

**Host keys** are shown, never rated. For each `HostKey` line (or, when there is none, each default key file sshd tries in the folder of `sshd_config`), the scan reads only the public key file `<file>.pub` (or the file itself when its name ends in `.pub`), never the private key. The row says the key type and size (for example `RSA 3072-bit`, `ECDSA P-256`), what that type is worth under the advisory, and whether `HostKeyAlgorithms` lets sshd use it. It is INFO, so it never changes a verdict or the exit code: sshd signs with the private key and ignores a public key file that does not match it, so the `.pub` file does not prove which key the server uses. No key data, fingerprint or comment is reported.

The `HostKeyAlgorithms` finding (or its "not set" line) also lists the host keys found, and says when the list allows `ecdsa-sha2-nistp384` but no public key file of an ECDSA P-384 host key was found: `ssh-keygen -A` on the tested distributions makes RSA 3072, ECDSA P-256 and Ed25519 keys (plus DSA 1024 on OpenSSH 8.x and ML-DSA-44 + Ed25519 on 10.5 and newer), never a P-384 key. OpenSSH development code after 10.6 (commit `fc6f265`, in no release yet) also makes an ML-DSA-87 + ECDSA P-384 composite key (`ssh-mldsa87-p384`) when built with OpenSSL; that is a different key type, not `ecdsa-sha2-nistp384`, so the note about a missing P-384 key still applies. Host keys only sign the start of a connection; whether recorded traffic can be read later depends on the key exchange, and OpenSSH has no ML-KEM-1024 key exchange, so no OpenSSH key exchange is CNSA 2.0.

A public key file that is missing, is not a regular file (a pipe, a device, a folder), is over 16 KiB, cannot be read, does not hold a key sshd would read, or holds a private key gives an INFO row with the reason; the scan goes on. With `--root`, key files are looked up inside the image.

**sshd's command line.** Options on sshd's command line are read before `sshd_config` and win. On a scan of the whole system, or of a disk image with `--root`, the scan reads the sshd service files where systemd keeps them (`ssh.service`, `sshd.service` and their drop-in files in `/etc/systemd/system`, `/usr/lib/systemd/system` and the other systemd folders) and the variable files they name (such as `/etc/default/ssh`, `/etc/sysconfig/sshd`). It never runs them. When the service starts sshd with `-f`, with `-o` setting an algorithm list, a host key setting or `Include`, or with a variable that is not empty, every list of that server is NOT RATED and says why (RHEL 8 passes its crypto policy this way). `-h` and `-c` only add host keys and certificates, and `-o` with another setting (Ubuntu 26.04 and newer, Arch and Kali set `AuthorizedKeysFile` this way in `sshd@.service`) changes no list: the lists stay rated. When the variables are empty, as in the Debian, Ubuntu and RHEL 9 defaults, the lists are rated. A `service` row in the CBOM says what was found; for an `sshd_config` that is not the system's own (a folder walk, a named file), it says the findings rest on that file alone. The places, service names, option letters, default key files and key types used here are in `crates/pqchunter-rulepack/rules/vendors/openssh.toml`, each with its source.

## Postfix

Postfix is read from `/etc/postfix/main.cf` and the `master.cf` next to it, on a scan of the whole system, of a disk image with `--root`, or when `main.cf` is named on the command line (`pqchunter all /etc/postfix/main.cf`). A named `main.cf` counts as Postfix's only when it holds a setting the pack names or a Postfix `master.cf` is next to it. Folder walks (`all <folder>`) do not read it. The settings are listed in the rule pack `rules/vendors/postfix.toml`.

What is rated: the SMTP server's protocol lists, `smtpd_tls_protocols` (used when TLS is offered but not required) and `smtpd_tls_mandatory_protocols` (used when TLS is required: security level `encrypt` or stronger, or wrapper mode on port 465). Each `smtpd` service in `master.cf` is followed with its own `-o` changes, read the way the daemon reads its options (they stop at the first word that is not an option, so a filter's `argv=... -oi` is not read). smtpd turns TLS on only when a server certificate is set (`smtpd_tls_cert_file`, `smtpd_tls_dcert_file` or `smtpd_tls_eccert_file`), so a line no service uses, or a service without a certificate, gives INFO, not a verdict. A service with an option the daemon refuses, `master_service_disable`, or only `smtpd_tls_chain_files` / `smtpd_tls_cert_file = none` (these depend on the Postfix version or on client certificate settings) is NOT RATED.

Covered: Postfix 2.10 and later. A list is rated only when every Postfix release from 2.10 on gives the same verdict: FAIL when every release reads it as allowing a version older than TLS 1.2 (for example `!SSLv2, !SSLv3`), INTERIM for TLS 1.2 and newer (for example `!SSLv2, !SSLv3, !TLSv1, !TLSv1.1`), PASS for TLS 1.3 only. Otherwise it is NOT RATED, because releases read the same list differently and a file scan cannot see the version. For example `>=TLSv1.2` means TLS 1.2 and newer from Postfix 3.6, but Postfix 3.5 (RHEL 8 and 9) refuses it and turns TLS off. The reason line says how each release range reads the list. A setting that is not set uses Postfix's built-in default, which allows TLS 1.0 in every release from 2.10 on, so it is FAIL.

The version facts (protocol names per release, built-in defaults, certificate settings) are in `crates/pqchunter-rulepack/rules/vendors/postfix.toml`, each with its source.

Shown but not rated: cipher grades and lists, key exchange groups, the mail client's lists (`smtp_tls_*`, `lmtp_tls_*`, which can change per destination) and the TLS proxy used by postscreen.

## Secrets

PQCHunter may read files that contain passwords or tokens. Values of settings with a known secret name (`password`, `token`, `secret`, `passphrase`, ...) become `[REDACTED]`, inline secrets are masked (`password=[REDACTED]`, `https://user:[REDACTED]@host`), and PEM private keys are removed. File paths are kept.

Collectors record only a short list of cryptography settings per product, so other lines (passwords, PINs, connection strings) never reach a report. Text read from files is shown with control characters escaped.

## Check a report

```sh
python3 -m pip install jsonschema
scripts/validate-cbom.py host.cdx.json
```

This checks the official CycloneDX 1.6 schema, unique `bom-ref` values, dependency links and message labels.

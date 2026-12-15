# Scan a network for SSH and TLS

This guide shows how to rate the SSH and TLS services on a network: from installing the tools to reading the report, on Linux, macOS and Windows.

**Only scan networks and systems you are authorized to scan.** A scan opens many connections: the TLS check alone opens 75 to 132 connections to every TLS port it finds. Ask the owner first, in writing.

## How it works

Three programs, each doing one job:

1. **nmap** connects to the hosts and writes what it saw to an XML file. You run it; PQCHunter never starts it.
2. **nmap-to-cbom** copies what nmap saw (SSH algorithm lists, TLS versions, cipher suites, groups and certificates) into a CycloneDX file (a CBOM). It rates nothing and opens no network connection.
3. **pqchunter-cli** rates every SSH and TLS item in that file with the same rules it uses for configuration files, and prints the report.

PQCHunter itself never touches the network: it only reads files. The three programs can run on three different machines; only `scan.xml`, then `scan.cbom.json`, has to move.

Contents:

- [1. Install](#1-install)
- [2. Scan and rate](#2-scan-and-rate)
- [3. Notes per system](#3-notes-per-system)
- [4. Larger and harder scans](#4-larger-and-harder-scans)
- [5. Read the report](#5-read-the-report)
- [6. CBOM contract](#6-cbom-contract) (for anyone writing their own converter)
- [7. What a network scan can prove](#7-what-a-network-scan-can-prove)

## 1. Install

**Linux and macOS, the short way.** Install `pqchunter-cli` ([install guide](install.md); releases after 0.0.3 also install `pqchunter-scan`), then run:

```sh
pqchunter-scan --setup
```

It checks that `pqchunter-cli`, `nmap-to-cbom` and `nmap` are on your `PATH` and shows a line for each. A problem is a yellow `warning:`. It installs or updates `nmap-to-cbom` after asking (`--setup --yes` does not ask; the checksum is always checked, and the signature too when [cosign](https://docs.sigstore.dev/) is installed). It never installs `pqchunter-cli` or `nmap`: for those it prints the command to run. The exit code is 0 when a scan can run and 2 when something is still missing. If a program is installed in a folder that is not on your `PATH`, add the folder to `PATH`; `NMAP_TO_CBOM` and `PQCHUNTER` can name the two PQCHunter programs.

The sections below are the same steps by hand (and the way on Windows).

### nmap

| System | Command |
|---|---|
| Debian, Ubuntu | `sudo apt-get update && sudo apt-get install nmap` (without `update`, a fresh system may not find the package) |
| Fedora, RHEL, Rocky | `sudo dnf install nmap` |
| SUSE | `sudo zypper install nmap` |
| Alpine | `sudo apk add nmap nmap-scripts` (`nmap` alone has none of the three scripts) |
| Arch | `sudo pacman -Syu nmap` (a plain `pacman -S nmap` fails on a fresh system, and `-Sy` alone is a partial upgrade, which Arch warns against) |
| macOS | `brew install nmap` |
| Windows | the installer from [nmap.org](https://nmap.org/download.html), which includes Npcap; see [Windows](#windows) |

Then check that the three scripts the scan needs are there (this sends nothing over the network):

```sh
nmap --script-help "ssh2-enum-algos,ssl-enum-ciphers,ssl-cert"
```

It must list `ssh2-enum-algos`, `ssl-cert` and `ssl-enum-ciphers`. If one is missing, install your system's nmap scripts package.

### pqchunter-cli

See the [install guide](install.md). Network scans need a release that reads CycloneDX files, which is any release after 0.0.2.

### nmap-to-cbom

The converter is released on its own, in releases named `nmap-to-cbom v<version>` on the [Releases page](https://github.com/monsoondream/PQCHunter/releases). Download the archive for your system and its `.sha256` and `.sigstore.json` files:

| System | Archive |
|---|---|
| Linux x86_64 (any distribution, static) | `nmap-to-cbom-v<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64 (any distribution, static) | `nmap-to-cbom-v<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple Silicon | `nmap-to-cbom-v<version>-aarch64-apple-darwin.tar.gz` |
| Windows x64 | `nmap-to-cbom-v<version>-x86_64-pc-windows-msvc.tar.gz` |

(There are also `-unknown-linux-gnu` builds; the static `musl` builds run on every Linux.)

Check the checksum:

- Linux: `sha256sum -c nmap-to-cbom-v<version>-<target>.tar.gz.sha256`
- macOS: `shasum -a 256 -c nmap-to-cbom-v<version>-<target>.tar.gz.sha256`
- Windows: see [Windows](#windows).

Check the signature with [cosign](https://docs.sigstore.dev/) (recommended). The converter is signed by its own release workflow, `converters.yml`, so its identity is not the one `pqchunter-cli` uses:

```sh
cosign verify-blob \
  --bundle nmap-to-cbom-v<version>-<target>.tar.gz.sigstore.json \
  --certificate-identity 'https://github.com/monsoondream/PQCHunter/.github/workflows/converters.yml@refs/tags/nmap-to-cbom-v<version>' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  nmap-to-cbom-v<version>-<target>.tar.gz
```

`Verified OK` means the archive was built by the converter's release workflow for that tag and has not been changed since. The build provenance can also be checked with `gh attestation verify nmap-to-cbom-v<version>-<target>.tar.gz --repo monsoondream/PQCHunter --signer-workflow monsoondream/PQCHunter/.github/workflows/converters.yml --source-ref refs/tags/nmap-to-cbom-v<version>`.

On Linux and macOS, `pqchunter-scan --setup` does all of the following for you. By hand: unpack it and put `nmap-to-cbom` in a folder on your `PATH` (Linux and macOS; `~/.local/bin` is where the installer puts `pqchunter-cli` for a normal user):

```sh
tar -xzf nmap-to-cbom-v<version>-<target>.tar.gz
mkdir -p ~/.local/bin && cp nmap-to-cbom ~/.local/bin/
```

The archive holds `nmap-to-cbom` (`nmap-to-cbom.exe` on Windows), its guide `nmap-to-cbom.md`, `LICENSE` and `NOTICE`. Apart from the identical `LICENSE` and `NOTICE`, no file name is the same as in the `pqchunter-cli` archive, so both can be unpacked into one folder.

## 2. Scan and rate

The same three commands on every system and in every shell (bash, zsh, cmd, PowerShell 5.1 and 7). Put your own targets in place of `192.0.2.0/24 www.example.test`:

```sh
nmap -sV -n --resolve-all --script "ssh2-enum-algos,ssl-enum-ciphers,ssl-cert" -oX scan.xml 192.0.2.0/24 www.example.test
nmap-to-cbom -o scan.cbom.json scan.xml
pqchunter-cli --target "network 192.0.2.0/24" --output rated.cdx.json all --path scan.cbom.json
```

**Targets** can be IP addresses, ranges (`192.0.2.0/24`), host names and domains, in any mix, as nmap reads them.

What the nmap options do:

| Option | Why |
|---|---|
| `-sV` | Finds SSH and TLS on any port, not only 22 and 443, and records the SSH protocol version from the server's banner |
| `-n` | No reverse DNS lookups, so the scanned addresses are not sent to your DNS server |
| `--resolve-all` | Asks nmap to scan every address of a host name, not only the first (but see [Host names](#host-names)) |
| `--script "..."` | The three scripts that read the SSH lists, the TLS versions and suites, and the certificate. Keep the double quotes: without them PowerShell splits the list at the commas |
| `-oX scan.xml` | nmap's XML, the converter's input. Keep it: it is the record of what was seen |

`nmap-to-cbom` prints `wrote scan.cbom.json (N services)` and then any warnings (hosts that did not answer, targets nmap skipped, hosts that timed out, ports that were not SSH or TLS). Exit code 0 means the file was written; any failure is exit code 2 and leaves no new file.

`pqchunter-cli` prints the report on the screen and writes the rated CBOM to `rated.cdx.json`. Its exit code is the same as for any scan (see [usage](usage.md#exit-codes)). `--target` is only the name shown in the report; the global options (`--target`, `--output`, `--ca-path`, `--no-system-ca`) go before `all`.

**One script for the three commands (Linux and macOS).** `pqchunter-scan` (in the source tree: `scripts/scan.sh`) runs them in order, for people who do not want to type them:

```sh
pqchunter-scan -d results 192.0.2.0/24 www.example.test
```

It writes `results/scan.xml`, `results/scan.cbom.json` and `results/rated.cdx.json`, shows the report, and exits with `pqchunter-cli`'s exit code (2 if nmap or the conversion failed; then nothing is rated). `-6` scans over IPv6. `-p PORTS` scans those TCP ports instead of nmap's 1000 most common: numbers and ranges such as `-p 22,443,8000-8100`, or `-p -` for all 65535 (slow). Anything else, such as `T:22` or `80-22`, is refused before nmap runs. Targets are hosts or networks; anything that does not look like one, or starts with `-`, is refused before nmap runs. The three programs must be installed (section 1): a missing one stops the scan with "run: pqchunter-scan --setup", and a scan never installs anything. While nmap runs, a terminal shows one line with the elapsed time (`nmap is scanning, 2m 15s elapsed`), which is erased when nmap ends; nmap's own messages (for example `Failed to resolve`) appear above it as they come. In a pipe, a file or a log there is no such line. `NMAP_TO_CBOM` and `PQCHUNTER` can name the two PQCHunter programs if they are not on `PATH`. The script is in the release archives for Linux and macOS (releases after 0.0.3), not in the Windows one: use the three commands there.

**Files and network results in one report.** `--path` can be given more than once, and other files can be named too:

```sh
pqchunter-cli --output rated.cdx.json all --path scan.cbom.json --path scan6.cbom.json --path /etc/ssh/sshd_config
```

**Always let the programs write their own files** (`-oX`, `-o`, `--output`), never with `>`: PowerShell 5.1 `>` writes UTF-16, which neither program reads.

## 3. Notes per system

### Linux

Without root, nmap uses a connect scan; `-sV` and the scripts still work. Colour works in any terminal. Certificates are checked against `SSL_CERT_FILE` and `SSL_CERT_DIR` when set, else the system's CA bundle file.

### macOS

Without root, nmap uses a connect scan, as on Linux. An archive downloaded with `curl` has no quarantine mark; one downloaded with a browser does, so remove it once with `xattr -d com.apple.quarantine nmap-to-cbom`.

Certificates are checked against `SSL_CERT_FILE` / `SSL_CERT_DIR` when set, else `/etc/ssl/cert.pem`. Root certificates added only to the Keychain are not seen: export them to a file and pass it with `--ca-path`.

### Windows

**These Windows notes have not been tested yet** (a Windows machine is needed). Please report what you see.

- **nmap:** the installer from [nmap.org](https://nmap.org/download.html) includes Npcap. nmap is also in winget (`winget search nmap` shows its ID); a winget install may leave Npcap out. After installing, open a new terminal so the new `PATH` is seen.
- **Without Npcap or Administrator rights**, nmap may not be able to send its own packets. If it says so, add `-sT -Pn` to the nmap command (a connect scan that does not ping first).
- **When `nmap` is not on `PATH`**, give its full path. It is usually installed in `C:\Program Files (x86)\Nmap`. In PowerShell: `& "C:\Program Files (x86)\Nmap\nmap.exe" -sV ...`; in cmd: `"C:\Program Files (x86)\Nmap\nmap.exe" -sV ...`.
- **Install PQCHunter and the converter.** Check each archive in PowerShell with `Get-FileHash <archive> -Algorithm SHA256` (or in cmd with `certutil -hashfile <archive> SHA256`) and compare the hash with its `.sha256` file. Then unpack both into one folder:

  ```
  mkdir C:\pqchunter
  tar -xzf pqchunter-<version>-x86_64-pc-windows-msvc.tar.gz -C C:\pqchunter
  tar -xzf nmap-to-cbom-v<version>-x86_64-pc-windows-msvc.tar.gz -C C:\pqchunter
  ```

  `tar` is built into Windows 10 and later. Windows Server 2016 has no `tar`; use 7-Zip there.
- **Run** the three commands of [section 2](#2-scan-and-rate) with `C:\pqchunter\nmap-to-cbom.exe` and `C:\pqchunter\pqchunter-cli.exe`, or add `C:\pqchunter` to `PATH`.
- **Certificates:** Windows has no CA bundle file, so a certificate whose issuer is not in the scan is NOT RATED unless the issuer is passed with `--ca-path`, or in a file or folder named by `SSL_CERT_FILE` or `SSL_CERT_DIR`.

## 4. Larger and harder scans

### Size: one /22 per run

Scan at most one /22 (1,024 addresses) per nmap run. Such a run stays in hours, not days, and its CBOM stays far below the 16 MiB PQCHunter reads per file. For more addresses, run nmap once per /22, each with its own `-oX` and `-o` file, and name every CBOM with `--path`:

```sh
pqchunter-cli --output rated.cdx.json all --path a.cbom.json --path b.cbom.json
```

If a CBOM is over 16 MiB, the converter still writes it but warns that PQCHunter will not rate it.

### Slow hosts

A host that answers very slowly can keep nmap busy for hours. Add `--host-timeout 30m` to the nmap command to give up on a host after 30 minutes. A host that hits the limit is counted as timed out: the converter warns, and the report gets a NOT RATED `scan coverage` row, so the scan never looks finished.

### IPv4 and IPv6 (dual-stack)

nmap scans one address family per run: IPv4 by default, IPv6 with `-6`. It skips targets of the other family (the converter warns about each one). For a host name with both kinds of address, run everything twice and name both files:

```sh
nmap -sV -n --resolve-all --script "ssh2-enum-algos,ssl-enum-ciphers,ssl-cert" -oX scan4.xml www.example.test
nmap -6 -sV -n --resolve-all --script "ssh2-enum-algos,ssl-enum-ciphers,ssl-cert" -oX scan6.xml www.example.test
nmap-to-cbom -o scan4.cbom.json scan4.xml
nmap-to-cbom -o scan6.cbom.json scan6.xml
pqchunter-cli --output rated.cdx.json all --path scan4.cbom.json --path scan6.cbom.json
```

### Host names

- **`--resolve-all` may not scan every address of a name.** In a test, nmap 7.98 scanned only one of a name's two addresses. If every address matters, give the addresses themselves as targets.
- **A name nmap cannot resolve** leaves nothing in the XML, so the converter cannot warn about it. Look for nmap's own `Failed to resolve "<name>"` line on its screen output.

### Extra nmap options

You may add nmap options, for example `-p` to choose ports or `--exclude` to leave hosts out. **Quote every value that holds a comma or a dot**, for example `-p "22,443,8443"` and `--exclude "192.0.2.5"`. PowerShell splits a bare comma list into separate arguments and cuts a `-name=value` argument at its first dot; quoted values work the same in every shell.

Keep `-sV` and the three scripts: without `-sV` SSH and TLS on unusual ports may be missed (the converter warns), and without the SSH banner every SSH service gets a NOT RATED `SSH protocol version` row.

### Rights and hosts that did not answer

Without root, Administrator or Npcap, nmap uses a connect scan, and its host discovery only tries TCP ports 80 and 443, so a firewalled host that has only SSH can look down. The converter warns when addresses did not answer; if a host you expect is missing, scan it again with `-Pn`.

### A leftover `.part` file

Both programs write their output to a side file first (`<OUT>.<number>.part`) and rename it to the real name only when it is complete. If a run is stopped (Ctrl-C, power cut), the `.part` file can stay behind. It is safe to delete, and it never blocks a later run.

## 5. Read the report

The report has the usual format (see [usage](usage.md#read-the-results)). Each row's `at:` is the service, for example `ssh://192.0.2.10:22` or `tls://192.0.2.10:443`, and the Programs list has one line per service. A finding that is the same on several services is shown once, with one `at:` line per service. nmap's name for a service found inside TLS is shown the way nmap shows it: `https` for a web server, `ssl/<name>` for others (for example `ssl/imap`):

```text
Programs:
  ssh://192.0.2.10:22 (ssh): FAIL (4 FAIL, 1 NOT RATED); scan.cbom.json
  tls://192.0.2.10:443 (https): FAIL (4 FAIL, 1 NOT RATED); scan.cbom.json
  tls://192.0.2.10:8443 (https-alt): NOT RATED (1 NOT RATED); scan.cbom.json
```

What each verdict can mean depends on what was scanned:

| What was scanned | Verdicts it can get | Why |
|---|---|---|
| **TLS** (versions, cipher suites, groups) | **only FAIL or NOT RATED** | A scan sees only what the server accepted out of what the scanner tried. The server may accept something weaker that the scanner did not try, so only a FAIL is exact. A result that would be PASS or INTERIM becomes NOT RATED, and the row says what the scan saw (`What the scan saw: INTERIM: ...`). When the scan saw INTERIM, the CNSA 2.0 fix line is still shown. |
| **SSH** algorithm lists | PASS, INTERIM, FAIL or NOT RATED, as in a `sshd_config` scan | The server sends its whole lists in the SSH handshake, so they are rated as complete lists. No SSH key exchange is CNSA 2.0 today, so INTERIM is the best an SSH service can read. |
| **Certificates** | PASS, INTERIM, FAIL or NOT RATED, as in a file scan | The certificate the server sent is rated as it is. |

So a TLS service line reads only FAIL or NOT RATED. A server set up for CNSA 1.0 only reads NOT RATED (exit code 4), never INTERIM: for example a server where nmap saw only TLS 1.2, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `secp384r1` and a P-384 certificate gives `NOT RATED (3 NOT RATED, 1 INTERIM)`.

**SSH scans and `sshd_config` scans can differ.** Two rules apply only to scanned SSH lists today: a MAC list is INFO (not used) when every cipher offered has built-in integrity (AES-GCM, ChaCha20-Poly1305), and a host certificate name in the host key list is NOT RATED. A file scan of the same server's `sshd_config` does not use these two rules yet.

**Certificates and trust.** The certificate row depends on the trust store of the machine that runs `pqchunter-cli`. nmap gives only the server's own certificate, not its chain, so pass the roots and intermediate certificates with `--ca-path` (or `SSL_CERT_FILE` / `SSL_CERT_DIR`) to get the same result on every machine. See [how the signer is found](usage.md#certificates-how-the-signer-is-found).

**Not scanned lines.** A file that is not a CBOM PQCHunter can read, or that lists no service, gets a `[CHECK] NOT SCANNED` line with the reason, as any other file does. When nothing else was scanned, the exit code is 2.

## 6. CBOM contract

This section is for anyone who writes a converter for another tool. Any file that follows it is rated; `pqchunter-cli` has no code for any one tool. Converters live in [`converters/`](../../converters/nmap/); the nmap one is the reference.

### 6.1 Document

- **Format:** JSON, UTF-8. A leading UTF-8 BOM is skipped. At most 16 MiB, 1,000,000 list entries in all, 10,000 services, and 128 levels of nesting in the fields that are read.
- **Recognised as CycloneDX:** after the BOM and white space the first byte is `{`, and the first 64 KiB hold `"bomFormat"`. A UTF-16 file whose start holds `bomFormat` is refused with a clear reason. Anything else is left to PQCHunter's other readers.
- **Required:** `"bomFormat": "CycloneDX"` and `"specVersion"` equal to `"1.6"` or `"1.7"`.
- **How the contract grows:** a property name never changes meaning; a new meaning gets a new name. A reader skips names it does not know. There is no version marker.
- **Scan coverage (optional):** `metadata.properties[]` may hold `pqchunter:scan:hosts_timed_out` and `pqchunter:scan:targets_skipped`, each a whole number as text: how many hosts the scanner gave up on and how many targets it skipped. Each count above 0 gives a NOT RATED `scan coverage` row, so a partial scan never reads PASS or INTERIM.
- **Read:** only the top-level `services`, `components` and `dependencies`, and the scan coverage counts in `metadata.properties`.
- **Repeated fields:** a JSON field given twice in one object is an error for the whole file.

### 6.2 Items read and what they must mean

A component is read only when **exactly one** service's `dependencies` entry lists its `bom-ref` in `dependsOn`, one level deep. An empty `bom-ref` is never linked.

**Meaning.** Each fact must be something the scanned server really did, not a configured or library-supported value:

- every version, cipher suite and group listed is one the server accepted in a handshake the tool made;
- SSH lists are exactly the lists the server sent in its SSH key exchange message (KEXINIT);
- `pqchunter:pem` holds the certificates exactly as the server sent them.

A tool that lists anything else gets FAIL rows for things never seen on the network.

| Kind | Recognised by (standard fields) | Required | Optional | Becomes |
|---|---|---|---|---|
| Service | top-level `services[]` | `bom-ref` | `name` and `version` (product and version), shown in the label. `endpoints[]`: IRIs such as `ssh://192.0.2.10:22`. Only endpoints of the form `<scheme>://...` count: the scheme has at least 2 characters (`[a-z][a-z0-9+.-]+`) and the endpoint holds no backslash. **The place** shown after `at:` is the first two such endpoints, as written, joined by `, `; with none, `service <bom-ref>`. | one line in the Programs list |
| SSH server | `assetType = "protocol"` and `protocolProperties.type = "ssh"` | `bom-ref` | `properties[]`: `pqchunter:ssh:<field>` (section 6.3). `protocolProperties.version`: the protocol from the server's banner (`"2.0"`, `"1.99"`). Only `"2.0"` adds no row; a missing version or any other value adds a NOT RATED `SSH protocol version` row, because without it the file does not say whether the server also takes SSH protocol 1. | rows: key exchange, host keys, ciphers, MACs (one row each, or one per direction when the two directions differ), and the protocol row when needed |
| TLS server, one component per protocol version | `assetType = "protocol"` and `protocolProperties.type = "tls"` | `bom-ref` | `protocolProperties.version`: `"SSLv2"`, `"SSLv3"`, `"1.0"`, `"1.1"`, `"1.2"` or `"1.3"`. `cipherSuites[].name`: IANA names. `cipherSuites[].tlsGroups[]`: IANA group names (CycloneDX 1.7). A TLS item with no version means "TLS found, no data": give suites only with a version, because suites on an item with no version are not rated (one NOT RATED row); their groups are still read. | a suites row when `cipherSuites` is not empty; adds to the service's versions and groups rows |
| Certificate | `assetType = "certificate"` | `bom-ref` | `properties[]`: `pqchunter:pem` = one or more PEM `CERTIFICATE` blocks, leaf first; a chain is welcome. Standard `certificateProperties` are allowed and ignored: the PEM is the only source. | a certificate row; it also makes the service's `TLS versions` row (NOT RATED when no TLS item gives a version) |

**Never read from the input:** `pqchunter:verdict`, `advisory_*`, `fix_*`, `description`, a scanner's own grades, or any other verdict text. Every verdict, advisory line and fix comes from PQCHunter's built-in rules.

Example files, one per kind, each passing the CycloneDX 1.7 schema: [SSH server](../../crates/pqchunter-cdx/tests/data/ssh.cbom.json), [TLS server](../../crates/pqchunter-cdx/tests/data/tls.cbom.json), [certificate](../../crates/pqchunter-cdx/tests/data/cert.cbom.json).

### 6.3 SSH list names

`pqchunter:ssh:<field>` = the names joined by `,`, exactly as the server sent them. `<field>` is a name from RFC 4253 section 7.1; nmap's `ssh2-enum-algos` prints exactly these keys.

| Field | Rated like (`sshd_config`) | Directions |
|---|---|---|
| `kex_algorithms` | `KexAlgorithms` | one list |
| `server_host_key_algorithms` | `HostKeyAlgorithms` | one list |
| `encryption_algorithms_client_to_server`, `encryption_algorithms_server_to_client` | `Ciphers` | one each |
| `mac_algorithms_client_to_server`, `mac_algorithms_server_to_client` | `MACs` | one each |
| `encryption_algorithms`, `mac_algorithms` (no direction) | as above | counts for both directions |
| `compression_algorithms_*`, `languages_*`, anything else | not read | |

### 6.4 Unknown or incomplete input

| Case | Report |
|---|---|
| Not JSON, or no `"bomFormat"` in the first 64 KiB | Not read as a CBOM. The other readers try it; if none takes it, it is NOT SCANNED with the reason. |
| A file over 16 MiB that no reader takes | NOT SCANNED: larger than 16 MiB |
| UTF-16 CycloneDX file | NOT SCANNED: the file is UTF-16; save it as UTF-8 or let the tool write the file itself |
| `bomFormat` not CycloneDX, unknown `specVersion`, bad JSON, over the entry budget or the service cap | NOT SCANNED with the reason. A JSON error shows only the line and column. When nothing else was scanned, stderr shows `Not scanned: <file> (<reason>)` and the exit code is 2. |
| No services at all (a scan that found no open port, a PQCHunter report or an SBOM) | NOT SCANNED: the file lists no network service |
| Services, but none links an SSH, TLS or certificate item (for example a scan that found only other open ports) | Only the count lines below; nothing is rated |
| Cryptographic items that no single service links: not linked, linked by two or more services, or of a kind not read (`algorithm`, `related-crypto-material`, protocol `ike`, `quic` ...) | One NOT SCANNED line per file with their count. Components with no `cryptoProperties` are ignored silently. |
| Services with no readable item of their own | One NOT SCANNED line per file with their count |
| Scan coverage counts above 0 | One NOT RATED row each; an unknown `pqchunter:scan:` name also gives one, and a value that is not a whole number gives one too. Written even when the file rates no service. |
| SSH item with none of the lists | One NOT RATED row `SSH algorithm lists` (and no protocol version row) |
| A list (or one direction of it) missing | One NOT RATED row for that list or direction |
| A list (or one direction of it) given more than once, by the same field twice or by a plain field plus a direction field | One NOT RATED row. **Neither copy is rated.** |
| MAC list, one direction | Depends on that direction's cipher list: every cipher has built-in integrity → INFO (not used); a known cipher without it is offered → rated; the cipher list is missing, given twice, or holds unknown names but no known cipher without built-in integrity → NOT RATED. |
| SSH banner version missing, `1.x`, or anything other than `2.0` | An extra NOT RATED `SSH protocol version` row |
| TLS item with a version not in the list above | One NOT RATED row `TLS item` |
| TLS item with no version but with `cipherSuites` | One NOT RATED row `cipher suites`, value `(no TLS version given)`; its groups are still read |
| TLS service with no readable version | Its `TLS versions` row is NOT RATED |
| Certificate item without `pqchunter:pem` | NOT RATED row `certificate` |
| `pqchunter:pem` with no `CERTIFICATE` or PKCS #7 block (a key block, plain text or any other bytes) | NOT SCANNED at the service's place |
| Unreadable PEM block | NOT SCANNED at the service's place |
| Endpoint, name or version longer than 300 bytes | Cut to 300 bytes at a character boundary and shown with `...` |

## 7. What a network scan can prove

What each nmap fact can prove, after the converter copies it:

| nmap fact (XML) | PASS exact? | INTERIM exact? | FAIL exact? | NOT RATED when |
|---|---|---|---|---|
| `ssh2-enum-algos` lists: key exchange, host key, cipher and MAC (the server's whole lists; only host key types the server has loaded) | yes | yes | yes | a name is unknown or the advisory is unclear about it |
| `compression_algorithms`, `languages_*` | not rated (not cryptography) | | | ignored |
| A list or direction missing (the script failed with `ERROR: ...`, or the server was not reached), or given twice | | | | always |
| `-sV` "protocol X" from the SSH banner (copied as the SSH version) | | | | for `1.99` (the server may also take SSH protocol 1, which this scan does not test), or when the scan ran without `-sV` |
| `ssh-hostkey` (type, bits) | not read: released nmap up to 7.993 gives nothing on OpenSSH 10 and misses RSA keys | | | |
| `ssl-enum-ciphers` versions seen (SSLv3 to TLS 1.3) | never | never | yes, if SSLv3, TLS 1.0 or TLS 1.1 is seen | when only TLS 1.2 or TLS 1.3 is seen. nmap never tries SSL 2 here, and nmap issue #3567 (7.98 to 7.993) can hide TLS 1.2. |
| `ssl-enum-ciphers` suite names and `kex_info` groups | never | never | yes, if a FAIL suite or group is seen | when no FAIL is seen; names with no grade (nmap's `-draft`, EXPORT and FORTEZZA names) are skipped. No nmap release offers ML-KEM-1024. |
| `kex_info` `rsa N` / `dh N` | dropped by the converter (a key size, not a group name) | | | **Known gap:** these are real facts, and under 3072 bits each would be an exact FAIL. On a server with both RSA and ECDSA certificates, ssl-cert shows only one, so a weak RSA key may appear nowhere else. Leaving them out can only turn a FAIL into NOT RATED, never into a better verdict. |
| `ssl-cert` PEM (the leaf only, one per port) | yes, as for a file | yes, as for a file | yes | the issuer was not found (pass intermediates with `--ca-path`; the system store differs per machine) |
| `ssl-cert` `pubkey`, `sig_algo`, `validity`, `md5`, `sha1`; subject and issuer text | never rated (the PEM holds them exactly); subject and issuer are copied for people to read only | | | |
| `strength`, `least strength`, `cipher preference`, `compressors`, `warnings` | never copied: these are nmap's own grades | | | |
| A TLS-like port with no `ssl-enum-ciphers` tables (`tunnel="ssl"`, a TLS service name, or `ssl-cert` only) | | | | always (no TLS version) |
| An open port nmap did not identify as SSH or TLS | | | | written as a service with no items; counted in the per-file NOT SCANNED line |
| Hosts that did not answer host discovery | | | | converter warning only (normal for an address range) |
| Hosts nmap marked timed out; targets nmap skipped | | | | a NOT RATED `scan coverage` row each, and converter warnings |

**In short:** with nmap, an SSH service can read INTERIM, FAIL or NOT RATED, and a TLS service only FAIL or NOT RATED. Every nmap version quirk can only make nmap see less, so it can only turn a FAIL into NOT RATED, never into a better verdict: 7.80 has no TLS 1.3, 7.94 knows no ML-KEM group, nmap issues #3567 and #3147, failed scripts and dropped key sizes.

## More

- The converter's own guide: [converters/nmap/README.md](../../converters/nmap/README.md).
- Real scrubbed nmap samples and the CBOMs made from them: [converters/nmap/tests/data/](../../converters/nmap/tests/data/).
- How each name is rated, with the full tables: [PQC-classification-method.md](PQC-classification-method.md).

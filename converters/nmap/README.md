# nmap-to-cbom

Copies what nmap saw (SSH algorithm lists, TLS versions, cipher suites, groups and certificates)
from nmap's XML into a CycloneDX 1.7 CBOM that `pqchunter-cli all --path` rates. It rates nothing
itself, runs no program and opens no network connection.

This file ships in the release archive as `nmap-to-cbom.md`.

**Only scan networks and systems you are authorized to scan.**

## Use

```
nmap-to-cbom -o OUT.cbom.json SCAN.xml
nmap-to-cbom --help | --version
```

`SCAN.xml` is nmap's XML (`-oX`). `-o -` writes the CBOM to stdout instead of a file (do not
redirect it with PowerShell 5.1's `>`, which writes UTF-16; name a file with `-o` there). The nmap command to run, how to install and check the
converter, and how to read the report are in the network scan guide:
https://github.com/monsoondream/PQCHunter/blob/main/docs/guides/network-scan.md

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `OUT` was written (warnings may follow) |
| 2 | Any failure: wrong usage, the input cannot be read or is not finished nmap XML, `OUT` names the input, is read-only or cannot be written. No new file is left behind, and an old `OUT` is kept. |

## What it prints

On success: `wrote OUT (N services)`, then a `warning:` line for each of these:

- targets nmap skipped (for example an IPv6 target in an IPv4 run);
- addresses that did not answer host discovery;
- hosts that timed out (their results may be incomplete);
- a scan made without `-sV`;
- certificates that were not copied because their PEM holds a block that is not a certificate
  (one line with the count and up to 3 of them);
- open ports that were not SSH or TLS as far as nmap could tell;
- endpoints left out because nmap gave an address, host name or port that is not valid;
- no open port found;
- a CBOM over 16 MiB, which PQCHunter will not rate (scan a smaller range: one /22 per nmap run).

Skipped targets and timed-out hosts are also written into the CBOM, so the report shows them as
NOT RATED `scan coverage` rows.

## Limits

- Refused input: a file that is not UTF-8, XML that declares or uses entities, an element over
  16 MiB, nesting deeper than 64, more than 32 attributes on one element, XML that ends early (a
  scan that did not finish) or goes on after `</nmaprun>`, an element name longer than 256 bytes,
  more than 10,000 open ports in one scan (PQCHunter reads at most that many services from one
  CBOM), and a scan nmap itself marked as an error.
- It streams: memory stays small (about 300 bytes per service), whatever the size of the scan.
- The output is written to `OUT.<number>.part` (readable by you only; it takes an old `OUT`'s
  permissions, and a new `OUT` stays readable by you only) and renamed to `OUT` only when complete, so the folder of `OUT` must be writable. A
  `.part` file left by a stopped run can be deleted. A device, a pipe, and on Linux and macOS
  `/dev/stdout`, `/dev/stderr`, `/dev/fd/N` and `/proc/self/fd/N`, are written straight.
- nmap's facts (script names, TLS service names, name changes) are built in from `nmap-facts.xml`;
  a new nmap name comes with a new converter release.
- It never copies a private key, nmap's own grades or any verdict.

## Versions

This converter writes only what `pqchunter-cli` releases after 0.0.2 read. Its own version is in
`Cargo.toml`; releases are tagged `nmap-to-cbom-v<version>`.

## Development

Its own Cargo workspace, not part of the main one. See the development guide:
https://github.com/monsoondream/PQCHunter/blob/main/docs/guides/development.md#converters

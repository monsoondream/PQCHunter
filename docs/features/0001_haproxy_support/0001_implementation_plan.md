# 0001 HAProxy support: implementation plan

## Goal

Read HAProxy's configuration and rate the TLS versions each listener accepts, exactly or NOT RATED, never a guess. It follows the same model as Postfix: a v2 rule pack (`crates/pqchunter-rulepack/rules/vendors/haproxy.toml`) holds the facts, and a small Rust layout reads the file the way HAProxy does.

Rating rule (same as all programs): PASS = CNSA 2.0, INTERIM = CNSA 1.0, FAIL = neither.

## What exists today

- `crates/pqchunter-rulepack/rules/vendors/haproxy.toml` is a v1 pack. It looks for `ssl-default-bind-ciphers` and `curves` by line. It has no `line_wins`, so every row is NOT RATED. It does not understand sections, `bind` lines or defaults.
- HAProxy shows up under "Found, not checked" when `/etc/haproxy/haproxy.cfg` exists.

## Facts to check first (no code before these are confirmed)

Each fact gets a source link (HAProxy's `doc/configuration.txt` for that version, or the source code) and, where possible, a test against real HAProxy in a container. Facts not yet checked are marked "to check".

1. **Sections.** `global`, `defaults` (named and unnamed), `frontend`, `listen`, `backend`, and the others that hold no TLS listeners (`peers`, `resolvers`, `userlist`, `cache`, `program`, `http-errors`, `ring`, `mailers`). Which ones can hold a `bind` line. To check.
2. **Where the TLS versions of a listener come from**, in order:
   1. options on the `bind` line itself: `ssl-min-ver`, `ssl-max-ver`, `no-sslv3`, `no-tlsv10`, `no-tlsv11`, `no-tlsv12`, `no-tlsv13`, and the old `force-*` options;
   2. per-certificate lines in a `crt-list` file (they can change options per server name);
   3. `ssl-default-bind-options` in `global`;
   4. HAProxy's built-in default, which changed between versions (thought to be TLS 1.2 minimum from 2.2; to check in `src/ssl_sock.c` per version).
3. **Line order.** What happens when an option is written twice on one `bind` line, and when `ssl-default-bind-options` is written twice in `global` (which one wins). To check.
4. **Only `bind` lines with `ssl` (or a QUIC address) use TLS.** A `bind` without `ssl` is plain TCP or HTTP: its TLS settings are not used. QUIC listeners (`quic4@`, `quic6@`) are TLS 1.3 only. To check.
5. **Keyword history.** The release each keyword appeared in (`ssl-min-ver`, `ssl-max-ver`, `ssl-default-bind-curves`, `ciphersuites`, QUIC). An unknown keyword makes HAProxy refuse to start; this decides which forms every covered version reads.
6. **Things the reader will not follow at first** (they give NOT RATED, never a verdict):
   - environment variables `"${NAME}"`;
   - conditional blocks `.if` / `.elif` / `.else` / `.endif`;
   - several configuration files or a folder given with `-f` (RHEL adds `/etc/haproxy/conf.d`, to check). The unit files are read as files; no program on the scanned machine is ever run;
   - `crt-list` files whose lines change the TLS versions.
7. **Standard file places per distribution** (Debian, Ubuntu, RHEL family, Arch): main file, extra folders, `crt-list` places. Checked by installing the package in containers.

## Open question for the user (needed before rating)

- **Lowest HAProxy version covered.** With Postfix the answer was "2.10 and later". For HAProxy, a floor such as 2.2 (the first long-term release with `ssl-min-ver` and, as thought, a TLS 1.2 default) would let most lines get a verdict. Without a floor, many lines can only be NOT RATED. The choice is the user's; the plan proposes 2.2 and waits for an answer.

## Design

### Rule pack (`crates/pqchunter-rulepack/rules/vendors/haproxy.toml`, schema v2)

- `[rulepack]`: `layout = "haproxy"`, `docs` links.
- `[discovery] main = "/etc/haproxy/haproxy.cfg"`.
- `[haproxy]` facts, all with sources:
  - protocol names HAProxy uses (`SSLv3`, `TLSv1.0` ... `TLSv1.3`) with TLS version numbers;
  - release ranges: which keywords each range knows, and the built-in minimum and maximum version;
  - the `no-*` options and what each turns off.
- `[[settings]]`: which settings are rated (the TLS versions per listener) and which are only shown (`ciphers`, `ciphersuites`, `curves`, `ssl-default-bind-ciphers`, server-side `ssl-default-server-*`, `server ... ssl` lines), each with a `why`.
- `[[samples]]`: small configs with the expected rows, tested on every build.

### Reader (`crates/pqchunter-rulepack/src/haproxy.rs`)

- Splits the file into sections, keeping line numbers. Handles quotes and backslash escapes as HAProxy does (to check). A `#` starts a comment.
- For each `frontend` / `listen` section, each `bind` line with `ssl`: the TLS versions it accepts, worked out from the bind options, then `global`, then the built-in default (from the pack facts).
- One row per `bind` line, so a report shows which listener is weak. Lines that are not used (a later line wins, a `bind` without `ssl`) are INFO "not used".
- The verdict is given only when every release range covered reads it the same, as with Postfix. Otherwise NOT RATED, with how each range reads it.
- Low complexity: small functions, no copies of the file text, lookups by index.

### Engine changes (`crates/pqchunter-rulepack/src/v2.rs`)

- Add `Layout::Haproxy` and its facts section. The Postfix code stays as it is.
- The v1 `haproxy.toml` is replaced by the v2 pack (the v1 engine stays for the other packs).

### Where it runs

Same as Postfix: whole-system scans, disk images (`--root`, inside the image only), and a named `haproxy.cfg` on the command line. Folder walks do not read it.

## Tests

1. Unit tests for the reader (sections, bind options, global defaults, built-in default, unused lines, NOT RATED cases).
2. Pack samples (`[[samples]]`), checked on every build.
3. An end-to-end test with a disk image (`--root`).
4. `scripts/distro-check.sh` installs HAProxy on all 17 images. The script compares what pqchunter reads with HAProxy's own view (`haproxy -c -f ...` run inside the test container only, never on a scanned machine).
5. Real connections in containers: for a few configs (default, `ssl-min-ver TLSv1.2`, `no-tlsv12`), try TLS 1.0, 1.1, 1.2 and 1.3 handshakes and check they match the verdict.
6. `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and clippy for the `micro` and `slim` builds.

## Docs

- `docs/guides/usage.md`: a "HAProxy" section (what is read, what is rated, what is NOT RATED and why).
- Local LLD (not committed): D-rows for the HAProxy decisions, marked Proposed until the user approves.

## Steps (in order)

| # | Step | Done when |
|---|------|-----------|
| 1 | Check the facts above against HAProxy's docs and source, per version | Each fact has a source link or a container test |
| 2 | Ask the user for the lowest version covered | The user has answered |
| 3 | Write `haproxy.toml` v2 (facts, settings, samples) | It loads and `check()` passes |
| 4 | Write the reader and the engine changes | Unit tests and pack samples pass |
| 5 | Wire discovery (whole system, `--root`, named file) | End-to-end test passes |
| 6 | Add HAProxy to `distro-check.sh`; run all 17 images | Every image with HAProxy shows it read, matching HAProxy's own view |
| 7 | Real handshake tests in containers | Handshakes match the verdicts |
| 8 | Docs and LLD rows | Usage guide updated |
| 9 | Full tests and lints, then fold into "PQCHunter 0.0.1" | All green, folded on `main` and `release-1` |

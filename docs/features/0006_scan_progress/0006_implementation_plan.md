# 0006 Scan progress and port choice: implementation plan

Date: 2026-12-15. Branch: `feature/0006-scan-progress` (from `develop` 26ced34).

## 1. Goal

While `pqchunter-scan` (`scripts/scan.sh`) runs nmap, the screen shows nothing, sometimes for many minutes. The user can't tell a working scan from a hung one. Show that the scan is alive, without changing anything for scripts, logs or the scan itself.

## 2. What the user sees

On a terminal, one line appears under the existing "scanning ..." line and is rewritten in place once a second:

```
pqchunter-scan: scanning 192.0.2.0/24 (only scan networks you are allowed to scan)
pqchunter-scan: nmap is scanning, 2m 15s elapsed
```

When nmap ends, that line is erased. The converter's line and the report follow, exactly as today. Nothing of the status line stays on the screen or in the scroll-back.

| Where the messages go | What changes |
|---|---|
| A terminal | the one status line, while nmap runs |
| A pipe, a file, cron, CI (`2> log`, `\| tee`) | **nothing: the output is the same as today, byte for byte** |
| A terminal with `TERM=dumb` (cannot rewrite a line) | nothing |

## 3. Rules that keep it out of the way

- **Only exact facts.** The line shows the elapsed time, which is always true. No percent, no time left, no spinner: the script doesn't know them, and a guess would be worse than nothing.
- **One line, never more.** It is rewritten in place (`\r` and "erase line") and erased at the end. It is about 40 characters for a scan under ten minutes, so it doesn't wrap on a normal terminal.
- **Only on a terminal.** The test: the messages (stderr) go to a terminal, and `TERM` isn't `dumb`. Logs and cron mail never see it.
- **stderr only,** like every other message of the script. Whatever reads the script's files or exit code sees no change.
- **nmap's own messages never share the line.** On a terminal, what nmap writes to stderr (an unresolved name, a warning) is kept in a temporary file while the line shows, and written right after the line is erased, in the same order as before. In a pipe or file nothing is kept: nmap writes straight to stderr as today.
- **The scan is not touched:** the nmap command and its flags stay as they are (still tested equal to the guide's), and so do `scan.xml`, the CBOM, the report and the exit codes.
- **It shows only while there is something to wait for.** The first status appears after one second, so a scan that fails at once (a bad target) never flashes it. The converter and the rating take well under a second and already print their own lines, so they get no status.
- **Ctrl-C leaves a clean screen.** The line is erased, the helper that draws it is stopped, and the script ends by the interrupt signal itself, as today (exit status 130 in a shell), so a calling script still sees an interrupt.
- **The helper can't outlive the scan.** Every second it checks that the script is still running and stops by itself if not. A plain `kill` of the script is not trapped (a trap would wait until nmap ends, and `timeout` or a service stop would hang), so it ends at once as today; the helper stops within a second, and a stale status line may stay on the screen in that case.

## 4. How

About 20 lines in `scripts/scan.sh`, in the scan part only (`--setup` and the part shared with `install.sh` are not touched):

```sh
# On a terminal, one line shows that nmap is still running and for how long. It is rewritten
# in place every second and erased when nmap ends, so nothing of it stays on the screen. It
# stops by itself when this script is gone.
show_elapsed() {
    trap 'rm -f "$errs"; exit 0' HUP      # a closed terminal ends the helper and its file
    start=$(date +%s)
    while sleep 1 && kill -0 $$ 2> /dev/null; do
        t=$(($(date +%s 2> /dev/null) - start))
        [ "$t" -ge 0 ] || t=0
        if [ "$t" -lt 60 ]; then span="${t}s"; else span="$((t / 60))m $((t % 60))s"; fi
        printf '\r\033[K%s: nmap is scanning, %s elapsed' "$name" "$span" >&2
    done
    rm -f "$errs"                          # the script was killed: its message file goes too
}
hide_elapsed() {                           # kill the helper, erase the line, drop the Ctrl-C trap
    ...
}
show_nmap_messages() {                     # write nmap's kept messages to stderr, remove the file
    ...
}
```

Around the nmap call:

1. If the messages go to a terminal and `TERM` isn't `dumb`: start `show_elapsed` in the background, keep its process id, and set a trap for Ctrl-C that calls `hide_elapsed` and then ends the script by the same signal.
2. Run nmap exactly as today; on a terminal its stderr goes to a temporary file (`mktemp`; if that fails there is no status line at all).
3. `hide_elapsed`, then `show_nmap_messages` (also when nmap failed, before the error message).

Details that matter:
- A background job of a script ignores Ctrl-C, so without the trap the helper would keep drawing after the script is gone. The trap stops it; the `kill -0 $$` check is the second safety.
- `date +%s`, `sleep 1`, `kill -0` and `printf` work the same in dash, bash 3.2 (macOS) and BusyBox.
- The elapsed time is read from the clock, not counted in steps, so it stays right if the terminal is paused. A clock set backwards shows `0s`, never a negative time. The first tick can read `1s` or `2s`, depending on where the second boundary falls.
- Both functions have complexity 2 or less.

## 5. Considered and not done

| Idea | Why not |
|---|---|
| A count of finished hosts, read from `scan.xml` while nmap writes it | Tested on 2026-12-15 with nmap 7.94SVN on 60 addresses: the count stayed at 0 for the whole run and jumped to 60 at the end, because nmap writes a whole group of hosts at once. A number that stays at 0 looks like a hang |
| nmap's own progress (`--stats-every`) | It changes the nmap command, which is tested to be the guide's command, and it adds progress entries to `scan.xml`, the record of what was seen |
| "1/3, 2/3, 3/3" stage lines | Steps 2 and 3 take under a second and already print their own lines; the extra lines would also change the output in logs |
| A spinner | It says less than the elapsed time and redraws ten times as often |
| A summary line left on the screen ("nmap finished in 2:15") | It would make terminal and log output differ for good; `scan.xml` already records the time |
| An option to turn it off (`-q`) | Not needed: it is off whenever the messages don't go to a terminal. Can be added later if someone asks |

## 6. Steps

Each step is one commit, `0006 step N: ...`.

| # | Step | Done when |
|---|---|---|
| 0 | Plan, status and rollback written; the user reviews them | the user agrees |
| 1 | The status line in `scripts/scan.sh` (section 4) and one line in its header comment | shellcheck is clean; the existing `scan-test.sh` passes unchanged |
| 2 | New cases in `scripts/scan-test.sh` (section 7) | they pass, and they fail when the status line is taken out again |
| 3 | Docs: one sentence in `network-scan.md`, in the paragraph about the scan helper | the guide matches the script |
| 4 | Checks: shellcheck, `install-test.sh` (the shared part is unchanged), `scan-test.sh`, `setup-check.sh` (its scan runs without a terminal, so it must be unchanged) | all pass |
| 5 | Review | no open findings |
| 6 | By hand, the user: one real scan on a terminal | the line ticks, is erased at the end, and Ctrl-C leaves a clean screen and no stray process |
| 7 | Pull request into `develop` (the user) | CI passes |

It reaches users with the next PQCHunter release, because `pqchunter-scan` is in the release archive. That release's notes get one line.

## 7. Tests

In `scripts/scan-test.sh` (runs in CI; a stub stands in for nmap, nothing is scanned):

- **No terminal, nothing changes.** With the messages in a file: no `\r` and no escape character in them, and the first line is the "scanning ..." line as before. All current tests pass unchanged.
- **On a terminal** (through `script`, as the colour tests do), with a stub nmap that takes 2 seconds: the output holds "nmap is scanning, 1s elapsed" (or 2s), then the erase sequence, then the converter's line; the exit code is still `pqchunter-cli`'s.
- **`TERM=dumb` on a terminal:** no status line.
- **A scan that fails at once** (the stub exits 1 immediately): no status line, exit 2, "nmap failed" as today.
- **Nothing left running:** after a scan on a terminal, no helper process of the script is left.
- The terminal cases need the `script` of util-linux (`-e`, `-c`); where `script` differs (macOS), they are skipped, like the colour cases.

By hand (step 6), because CI has no real terminal and no real nmap: the look of the line, Ctrl-C, and a window 50 columns wide.

No Rust code changes, so the binary sizes and the workspace tests are not affected; the before-commit checks of AGENTS.md are run all the same.

## 8. Known limits

- **A scan put in the background with the messages still on the terminal** keeps drawing there. Redirecting the messages (`2> scan.log`) turns the status off.
- **A terminal narrower than 47 columns** wraps the line, and each second adds a line. Normal terminals are 80 or wider.
- **No percent and no time left,** by design (section 3).

## 9. Added: choosing the ports (`-p`)

Added on 2026-12-15 at the user's request, in this feature. Before, `pqchunter-scan` always scanned nmap's 1000 most common ports, and an extra nmap option could not be passed (anything that starts with `-` is refused as a target, so it cannot be read as an option).

```
pqchunter-scan -p 22,443,8000-8100 192.0.2.0/24
pqchunter-scan -p - host.example.test        # all 65535 ports; slow
```

- **Accepted:** TCP port numbers from 1 to 65535 and upward ranges, separated by commas, or `-` for all (sent to nmap as `1-65535`). SSH and TLS run over TCP, so nmap's `T:`/`U:` prefixes are not accepted.
- **Refused before nmap runs**, exit 2, with "not a port list": an empty value, 0 or over 65535, a range that runs down (`80-22`), an open range (`22-`), an empty item (`22,,443`), any other character (a space, `;`, `$(...)`, a letter).
- **Passed as one argument,** `-p<ports>`, after `-6` and before the guide's flags. Without `-p` the nmap command is exactly the guide's, as before.
- **Shown** in the first line: `scanning 192.0.2.1 on ports 22,443 (only scan ...)`.
- **Checked:** `scan-test.sh` (the value reaches nmap; `-p -`; `-6` with `-p`; 18 bad values refused and nmap not run); the same values under dash, bash and BusyBox sh and with mawk and BusyBox awk; the container check runs a good and a bad list with each image's own awk (mawk on Ubuntu and Debian, BusyBox on Alpine, gawk on Rocky); a real nmap scan of loopback with `-p 22,8443-8444` scanned exactly those 3 ports, and `-p -` all 65535.
- **Not done:** `--top-ports`, `-F`, or passing any other nmap option through, which would open the target check to option injection.

## 10. Open points for the user

- **A.** The wording: `nmap is scanning, 2m 15s elapsed` (the unit is written out: `0:14` could be taken for a ratio or a distance).
- **B.** Once a second. Every 5 seconds would be calmer but looks stuck for the first seconds.

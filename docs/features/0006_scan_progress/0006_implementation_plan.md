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
- **nmap's own messages never share the line.** On a terminal, what nmap writes to stderr (an unresolved name, a warning) goes to a temporary file, and the helper passes it on above the status line within a second, so a warning is seen while the scan runs. The last messages are passed on when nmap ends, also after Ctrl-C. In a pipe or file nothing is kept: nmap writes straight to stderr as today, and the output is byte for byte the same as before the feature.
- **The scan is not touched:** the nmap command and its flags stay as they are (still tested equal to the guide's), and so do `scan.xml`, the CBOM, the report and the exit codes.
- **It shows only while there is something to wait for.** The first status appears after one second, so a scan that fails at once (a bad target) never flashes it. The converter and the rating take well under a second and already print their own lines, so they get no status.
- **Ctrl-C leaves a clean screen.** nmap's messages so far are shown, the line is erased, the helper that draws it is stopped, and the script ends by the interrupt signal itself, as today (exit status 130 in a shell), so a calling script still sees an interrupt.
- **The helper can't outlive the scan.** Every second it checks that the script is still running and stops by itself if not. A plain `kill` of the script is not trapped (a trap would wait until nmap ends, and `timeout` or a service stop would hang), so it ends at once as today; the helper stops within a second, and a stale status line may stay on the screen in that case.

## 4. How

About 60 lines in `scripts/scan.sh`, in the scan part only (`--setup` and the part shared with `install.sh` are not touched). Functions:

| Function | What it does |
|---|---|
| `show_elapsed` | the helper, run in the background: every second it passes on nmap's new messages and redraws the line; it stops when the script is gone, removing the message file; on a closed terminal (HUP) it removes the file and stops; asked to stop (TERM) it passes on the last messages first |
| `pass_messages` | writes what nmap added to the message file since the last call, above the line (`tail -c` and `head -c`); the count is moved on before writing, so a stop in the middle never writes a message twice |
| `hide_elapsed` | stops the helper, erases the line, removes the message file, drops the Ctrl-C trap |

Around the nmap call:

1. If stderr is a terminal, `TERM` isn't `dumb` and `mktemp` works (its error is not shown): copy the terminal to file 3 (`exec 3>&2`), start `show_elapsed` in the background, and set a Ctrl-C trap that calls `hide_elapsed` and ends the script by the same signal.
2. Run nmap exactly as today; on a terminal its stderr goes to the message file.
3. `hide_elapsed` (also when nmap failed, before the error message).

Details that matter:
- **Everything on the screen goes through file 3.** The Ctrl-C trap runs while nmap's `2> file` redirection is still in place, so anything the trap wrote to stderr would land in the message file and be deleted. File 3 stays open to the terminal (nmap inherits it, unused).
- **The helper sleeps with `sleep 1 & wait $!`,** so a stop request is handled at once, not after the current second.
- A background job of a script ignores Ctrl-C, so without the trap the helper would keep drawing after the script is gone. The trap stops it; the `kill -0 $$` check is the second safety.
- `date +%s`, `sleep 1`, `kill -0`, `printf`, `tail -c`, `head -c` and `wc -c` work the same in dash, bash 3.2 (macOS) and BusyBox; `wc` may pad its number with spaces (macOS), which `$((size + 0))` removes.
- The elapsed time is read from the clock, not counted in steps, so it stays right if the terminal is paused. A clock set backwards shows `0s`, never a negative time. The first tick can read `1s` or `2s`, depending on where the second boundary falls.
- User text (targets, ports) is printed with `printf '%s'`, never `echo`, so a backslash in it is printed as it is.
- Each function has complexity 3 or less.

## 5. Considered and not done

| Idea | Why not |
|---|---|
| A count of finished hosts, read from `scan.xml` while nmap writes it | Tested on 2026-12-15 with nmap 7.94SVN on 60 addresses: the count stayed at 0 for the whole run and jumped to 60 at the end, because nmap writes a whole group of hosts at once. A number that stays at 0 looks like a hang |
| nmap's own progress (`--stats-every`) | It changes the nmap command, which is tested to be the guide's command, and it adds progress entries to `scan.xml`, the record of what was seen |
| "1/3, 2/3, 3/3" stage lines | Steps 2 and 3 take under a second and already print their own lines; the extra lines would also change the output in logs |
| A spinner | It says less than the elapsed time and redraws ten times as often |
| Holding nmap's messages until nmap ends | Tried first (step 5b): a warning such as an unresolved name could then appear hours late on a long scan, and Ctrl-C threw the messages away |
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

- **No terminal, nothing changes.** With the messages in a file: no `\r`, no escape character and no "elapsed" in them, and the first line is the "scanning ..." line as before; an nmap message reaches the file as before. All current tests pass unchanged.
- **On a terminal** (through `script`, as the colour tests do), with a stub nmap that takes 2 seconds: the output holds "nmap is scanning, 1s elapsed" (or 2s), then the erase sequence, then the converter's line; the exit code is still `pqchunter-cli`'s.
- **`TERM=dumb` on a terminal:** no status line.
- **A scan that fails at once** (the stub exits 1 immediately): no status line, exit 2, "nmap failed" as today.
- **Nothing left running:** after a scan on a terminal, no helper process of the script is left.
- **nmap's message on a terminal** (the stub writes one at once): shown, never on the status line, and the line is erased at the end.
- **Ctrl-C on a terminal** (`script` passes a `^C` keystroke after 2.5 seconds): exit status 130, nmap's message shown, the line erased, no helper left.
- **`-p`:** see section 9.
- The terminal cases need the `script` of util-linux (`-e`, `-c`); where `script` differs (macOS), they are skipped, like the colour cases.

By hand (step 6), because CI has no real terminal and no real nmap: the look of the line, Ctrl-C, and a window 50 columns wide.

No Rust code changes, so the binary sizes and the workspace tests are not affected; the before-commit checks of AGENTS.md are run all the same.

## 8. Known limits

- **A partly written nmap message** (no line end yet when the helper reads the file) is followed by the status text on the same line, once. nmap writes whole lines, so this was not seen in tests.
- **A parent that kills the script but never collects its exit status** keeps the script as a zombie, which still counts as running, so the line keeps ticking until the parent collects it. Shells and service managers collect at once.
- **A full temporary folder** stops nmap's messages from being kept, with no warning; the scan itself is not affected.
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
- **Refused before nmap runs**, exit 2, with "not a port list": an empty value, 0 or over 65535, a range that runs down (`80-22`), an open range (`22-`), an empty item (`22,,443`), any other character (a space, `;`, `$(...)`, a letter, a backslash). The characters are checked by the shell first, and awk reads the value as input, never as a program variable, because `awk -v` turns `\061` into `1` and would let such text through.
- **Passed as one argument,** `-p<ports>`, after `-6` and before the guide's flags. Without `-p` the nmap command is exactly the guide's, as before.
- **Shown** in the first line: `scanning 192.0.2.1 on ports 22,443 (only scan ...)`.
- **Checked:** `scan-test.sh` (the value reaches nmap; `-p -`; `-6` with `-p`; 22 bad values refused and nmap not run, among them `\0612` and `22\`); the same values under dash, bash and BusyBox sh and with mawk and BusyBox awk; the container check runs a good and a bad list with each image's own awk (mawk on Ubuntu and Debian, BusyBox on Alpine, gawk on Rocky) and checks that nmap gets `-p22,443,8000-8100`; a real nmap scan of loopback with `-p 22,8443-8444` scanned exactly those 3 ports, and `-p -` all 65535.
- **Not done:** `--top-ports`, `-F`, or passing any other nmap option through, which would open the target check to option injection.

## 10. Open points for the user

- **A.** The wording: `nmap is scanning, 2m 15s elapsed` (the unit is written out: `0:14` could be taken for a ratio or a distance).
- **B.** Once a second. Every 5 seconds would be calmer but looks stuck for the first seconds.

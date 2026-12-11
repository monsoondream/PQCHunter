# Security

## Report a problem

Please do not open a public issue for a security problem.
Use the repository's private "Report a vulnerability" button (Security tab).

Tell us:
- what you ran (command and version),
- what happened,
- a small file that shows it, with no real secrets or private keys in it.

## What counts as a security problem

- A secret (password, token, private key) written to a report.
- A wrong verdict: PASS or INTERIM where the right answer is FAIL or NOT RATED.
- The scanner reading or loading files outside the folder or `--root` it was given.
- The scanner loading a library from a scanned folder or image.
- A crash or hang on a crafted file.
- A converter (`converters/`) copying a private key or a verdict into its output, or crashing or hanging on a crafted input file.
- A crafted CBOM making `pqchunter-cli` open a network path.

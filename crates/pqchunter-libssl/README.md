# pqchunter-libssl

Live check of the installed OpenSSL: asks the system's libssl what programs get by default.

This crate is one part of [PQCHunter](https://github.com/monsoondream/PQCHunter), a tool that finds
the cryptography a system uses, writes it as a CycloneDX CBOM, and rates it against NSA's CNSA 2.0
advisory. To scan a system, install the command-line tool:

```sh
cargo install pqchunter-cli
```

This crate's API is made for PQCHunter itself and may change between releases.

## License

Apache-2.0

# pqchunter-cdx

CycloneDX 1.6 CBOM writer, built directly on pqchunter-core domain types, and reader for
network-service CBOMs (CycloneDX 1.6 and 1.7).

The writer turns PQCHunter's findings into a CycloneDX 1.6 CBOM. The reader (`read`) takes a
CBOM that describes network services, such as one made from an nmap scan, and gives each
service with the SSH, TLS and certificate items that only it lists. The reader rates nothing.
It reads files of up to 1,000,000 list entries and 100,000 services, borrows text from the
input instead of copying it, and its errors name only a line and column, never the input.

This crate is one part of [PQCHunter](https://github.com/monsoondream/PQCHunter), a tool that finds
the cryptography a system uses, writes it as a CycloneDX CBOM, and rates it against NSA's CNSA 2.0
advisory. To scan a system, install the command-line tool:

```sh
cargo install pqchunter-cli
```

This crate's API is made for PQCHunter itself and may change between releases.

## License

Apache-2.0

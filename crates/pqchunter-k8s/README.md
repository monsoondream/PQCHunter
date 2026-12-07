# pqchunter-k8s

Kubernetes static pod manifests, kubelet config, and PKI collector implementing pqchunter_core::Collector.

This crate is one part of [PQCHunter](https://github.com/monsoondream/PQCHunter), a tool that finds
the cryptography a system uses, writes it as a CycloneDX CBOM, and rates it against NSA's CNSA 2.0
advisory. To scan a system, install the command-line tool:

```sh
cargo install pqchunter-cli
```

This crate's API is made for PQCHunter itself and may change between releases.

## License

Apache-2.0

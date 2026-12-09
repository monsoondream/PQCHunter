# nmap-to-cbom

Copies what nmap saw (SSH algorithm lists, TLS versions, suites and groups, certificates) from
nmap's XML into a CycloneDX 1.7 CBOM that `pqchunter-cli all --path` rates. It rates nothing
itself, runs no program and opens no network connection.

```
nmap-to-cbom -o OUT.cbom.json SCAN.xml
```

Exit 0 means the file was written; every failure is exit 2 and leaves no new file.

#!/usr/bin/env python3
"""Check pqchunter CBOM files against the official CycloneDX JSON schema of their specVersion
(1.6 or 1.7), plus rules the schema cannot express: every bom-ref is unique, every dependency
ref exists, every message starts with its verdict label, and (optionally) no given secret text
appears anywhere.

Usage: scripts/validate-cbom.py [--secret TEXT]... report.cdx.json...
Needs: python3 -m pip install jsonschema
Each schema is downloaded once into one folder per version, cdx-<version>, under
$PQCHUNTER_SCHEMA_DIR (default ~/.cache/pqchunter); it is not stored in the repository.
"""
import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

SCHEMA_BASE = "https://raw.githubusercontent.com/CycloneDX/specification/{version}/schema/"
# The schema files of each version read; the first one is the main schema.
SCHEMA_FILES = {
    "1.6": ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"),
    "1.7": ("bom-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json",
            "cryptography-defs.schema.json"),
}
LABELS = {"pass", "interim", "fail", "info", "not-rated"}


def schema_dir(version: str) -> Path:
    root = Path(os.environ.get("PQCHUNTER_SCHEMA_DIR", Path.home() / ".cache" / "pqchunter"))
    path = root / f"cdx-{version}"
    path.mkdir(parents=True, exist_ok=True)
    for name in SCHEMA_FILES[version]:
        target = path / name
        if not target.exists():
            with urllib.request.urlopen(SCHEMA_BASE.format(version=version) + name, timeout=60) as resp:
                target.write_bytes(resp.read())
    return path


def make_validator(version: str):
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    path = schema_dir(version)
    names = SCHEMA_FILES[version]
    docs = {name: json.loads((path / name).read_text()) for name in names}
    registry = Registry()
    for name, doc in docs.items():
        resource = Resource.from_contents(doc)
        registry = registry.with_resources([(name, resource), (doc.get("$id", name), resource)])
    return Draft7Validator(docs[names[0]], registry=registry)


def schema_problems(bom: dict, validators: dict) -> list:
    """Schema errors for the file's specVersion; each version's validator is made once."""
    version = bom.get("specVersion")
    if version not in SCHEMA_FILES:
        return [f"specVersion {str(version)[:20]!r} is not checked; only {', '.join(SCHEMA_FILES)}"]
    if version not in validators:
        validators[version] = make_validator(version)
    return [f"schema: {'/'.join(map(str, e.absolute_path))}: {e.message[:160]}"
            for e in validators[version].iter_errors(bom)]


def extra_checks(bom: dict) -> list:
    problems = []
    comps = bom.get("components", [])
    refs = [c["bom-ref"] for c in comps if "bom-ref" in c]
    dupes = {r for r in refs if refs.count(r) > 1}
    if dupes:
        problems.append(f"duplicate bom-ref: {sorted(dupes)[:5]}")
    known = set(refs) | {s["bom-ref"] for s in bom.get("services", []) if "bom-ref" in s}
    for dep in bom.get("dependencies", []):
        for ref in [dep["ref"], *dep.get("provides", []), *dep.get("dependsOn", [])]:
            if ref not in known:
                problems.append(f"dependency points to missing bom-ref: {ref}")
    for comp in comps:
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        verdict = props.get("pqchunter:verdict")
        if verdict is None:
            continue
        if verdict not in LABELS:
            problems.append(f"{comp.get('bom-ref')}: unknown verdict {verdict}")
        if not comp.get("description", "").startswith(verdict.upper().replace("-", " ")):
            problems.append(f"{comp.get('bom-ref')}: message does not start with {verdict.upper().replace('-', ' ')}")
        if verdict == "info" and "pqchunter:policy_compliant" in props:
            problems.append(f"{comp.get('bom-ref')}: INFO item claims a compliance result")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--secret", action="append", default=[], help="text that must not appear")
    parser.add_argument("reports", nargs="+")
    args = parser.parse_args()

    validators = {}
    failed = 0
    for report in args.reports:
        text = Path(report).read_text()
        bom = json.loads(text)
        problems = schema_problems(bom, validators)
        problems += extra_checks(bom)
        problems += [f"secret found in report: {s[:3]}..." for s in args.secret if s in text]
        status = "OK " if not problems else "BAD"
        print(f"{status} {report} ({len(bom.get('components', []))} components)")
        for problem in problems[:20]:
            print(f"    {problem}")
        failed += bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

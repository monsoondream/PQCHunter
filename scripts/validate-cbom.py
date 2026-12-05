#!/usr/bin/env python3
"""Check pqchunter CBOM files against the official CycloneDX 1.6 JSON schema, plus rules the
schema cannot express: every bom-ref is unique, every dependency ref exists, every message
starts with its verdict label, and (optionally) no given secret text appears anywhere.

Usage: scripts/validate-cbom.py [--secret TEXT]... report.cdx.json...
Needs: python3 -m pip install jsonschema
The schema is downloaded once into $PQCHUNTER_SCHEMA_DIR (default ~/.cache/pqchunter/cdx-1.6);
it is not stored in the repository.
"""
import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

SCHEMA_BASE = "https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/"
SCHEMA_FILES = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")
LABELS = {"pass", "interim", "fail", "info", "not-rated"}


def schema_dir() -> Path:
    default = Path.home() / ".cache" / "pqchunter" / "cdx-1.6"
    path = Path(os.environ.get("PQCHUNTER_SCHEMA_DIR", default))
    path.mkdir(parents=True, exist_ok=True)
    for name in SCHEMA_FILES:
        target = path / name
        if not target.exists():
            with urllib.request.urlopen(SCHEMA_BASE + name, timeout=60) as resp:
                target.write_bytes(resp.read())
    return path


def make_validator(path: Path):
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource

    docs = {name: json.loads((path / name).read_text()) for name in SCHEMA_FILES}
    registry = Registry()
    for name, doc in docs.items():
        resource = Resource.from_contents(doc)
        registry = registry.with_resources([(name, resource), (doc.get("$id", name), resource)])
    return Draft7Validator(docs["bom-1.6.schema.json"], registry=registry)


def extra_checks(bom: dict) -> list:
    problems = []
    comps = bom.get("components", [])
    refs = [c["bom-ref"] for c in comps if "bom-ref" in c]
    dupes = {r for r in refs if refs.count(r) > 1}
    if dupes:
        problems.append(f"duplicate bom-ref: {sorted(dupes)[:5]}")
    known = set(refs)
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

    validator = make_validator(schema_dir())
    failed = 0
    for report in args.reports:
        text = Path(report).read_text()
        bom = json.loads(text)
        problems = [f"schema: {'/'.join(map(str, e.absolute_path))}: {e.message[:160]}"
                    for e in validator.iter_errors(bom)]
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

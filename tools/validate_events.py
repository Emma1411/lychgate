#!/usr/bin/env python3
"""Validate JSONL events against docs/schemas/event.v2.schema.json.

Usage: python3 tools/validate_events.py events.jsonl [schema.json]
Exit code 1 if any line is invalid.
Requires: pip install "jsonschema[format]"   (the [format] extra enforces date-time)
"""
import json, sys
from jsonschema import Draft202012Validator, FormatChecker

path = sys.argv[1]
schema_path = sys.argv[2] if len(sys.argv) > 2 else "docs/schemas/event.v2.schema.json"
validator = Draft202012Validator(json.load(open(schema_path)), format_checker=FormatChecker())
bad = ok = 0
for n, line in enumerate(open(path), 1):
    line = line.strip()
    if not line:
        continue
    try:
        ev = json.loads(line)
    except json.JSONDecodeError as e:
        print(f"line {n}: invalid JSON: {e}"); bad += 1; continue
    errs = sorted(validator.iter_errors(ev), key=lambda e: list(e.path))
    if errs:
        bad += 1
        print(f"line {n}: INVALID")
        for e in errs[:5]:
            where = ".".join(map(str, e.path)) or "(root)"
            print(f"   - {where}: {e.message[:140]}")
    else:
        ok += 1
print(f"{ok} valid, {bad} invalid")
sys.exit(1 if bad else 0)
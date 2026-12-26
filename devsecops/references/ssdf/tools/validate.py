#!/usr/bin/env python3
"""Validate rule catalogs and (optionally) a findings report.
Usage: python tools/validate.py [report.json]
Needs: pip install pyyaml jsonschema
"""
import glob, json, os, re, sys
import yaml
from jsonschema import Draft202012Validator

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
errors = []

def err(msg): errors.append(msg)

rule_schema = json.load(open(os.path.join(ROOT, "schema/rule.schema.json")))
report_schema = json.load(open(os.path.join(ROOT, "schema/report.schema.json")))

catalog_rules = {}   # id -> rule
for path in sorted(glob.glob(os.path.join(ROOT, "rules/*.yaml"))):
    name = os.path.basename(path)
    if name.startswith("_"):
        continue
    cat = yaml.safe_load(open(path))
    valid = set(cat.get("valid_task_ids", []))
    retired = set(cat.get("retired_ids", []))
    for r in cat.get("rules", []):
        for e in Draft202012Validator(rule_schema).iter_errors(r):
            err(f"{name}:{r.get('id')}: {e.message}")
        if r["id"] in catalog_rules:
            err(f"{name}: duplicate id {r['id']}")
        catalog_rules[r["id"]] = r
        task = r.get("ref", {}).get("task")
        if valid and task:
            if task in retired:
                err(f"{name}:{r['id']}: task {task} is retired")
            elif task not in valid:
                err(f"{name}:{r['id']}: unknown task {task}")
        if r.get("mode") in ("auto", "assisted") and r.get("scope") != "org":
            pass
    for q in cat.get("manual_questions", []):
        catalog_rules[q["id"]] = {"mode": "manual"}

print(f"catalog rules loaded: {len(catalog_rules)}")

SECRET = re.compile(r"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
CLAIM = re.compile(r"\b(is|are|fully)\s+(compliant|certified)\b|\bconforms? to\b", re.I)

if len(sys.argv) > 1:
    rep = json.load(open(sys.argv[1]))
    for e in Draft202012Validator(report_schema).iter_errors(rep):
        err(f"report: {'/'.join(map(str, e.absolute_path))}: {e.message}")
    seen = set()
    for f in rep.get("findings", []):
        rid = f.get("rule_id")
        if rid not in catalog_rules:
            err(f"report: rule_id not in catalog: {rid}")
        if rid in seen:
            err(f"report: duplicate finding for {rid}")
        seen.add(rid)
        rule = catalog_rules.get(rid)
        if rule and f.get("derivation") != rule.get("derivation") and "derivation" in rule:
            err(f"report: {rid}: derivation differs from catalog")
        if rule and rule.get("derivation") == "inferred" and f.get("confidence") == "high" and not f.get("evidence"):
            err(f"report: {rid}: high confidence without evidence")
        blob = json.dumps(f)
        if SECRET.search(blob):
            err(f"report: {rid}: possible unredacted secret")
        if CLAIM.search(f.get("reasoning", "")):
            err(f"report: {rid}: compliance/certification claim (R5)")

if errors:
    print("\n".join(errors)); sys.exit(1)
print("OK")

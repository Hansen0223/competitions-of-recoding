"""Read-only check: python check_result.py CASE_JSON RESULT_JSON [--artifacts REL ...]
Exit 1 for errors. Review warnings manually. No scientific or semantic grading.
"""
import argparse
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import sys


def load_json(path):
    def unique(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError(f"duplicate key in {path.name}")
        return data

    def reject(value):
        raise ValueError(f"non-JSON number {value} in {path.name}")

    data = json.loads(path.read_text(encoding="utf-8-sig"),
                      object_pairs_hook=unique, parse_constant=reject)
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} must be a JSON object")
    return data


def artifact(base, name):
    parts = name.replace("\\", "/").split("/")
    if (not name or PureWindowsPath(name).drive or ":" in name or
            any(x in ("", "..") for x in parts)):
        raise ValueError("expected a relative path without '..'")
    p = base
    for part in parts:
        p = p / part
        if p.is_symlink() or getattr(p, "is_junction", lambda: False)():
            raise ValueError("linked path")
    if not p.resolve(strict=True).is_relative_to(base) or not p.is_file():
        raise ValueError("expected a regular file inside the result directory")
    h, size = hashlib.sha256(), 0
    old = p.stat()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            size += len(block)
            h.update(block)
    new = p.stat()
    if (old.st_ino != new.st_ino or old.st_mtime_ns != new.st_mtime_ns
            or not old.st_size == new.st_size == size):
        raise ValueError("file changed during check")
    return dict(path=name, bytes=size, sha256=h.hexdigest())


def external(v):
    if isinstance(v, list):
        return any(map(external, v))
    if isinstance(v, dict):
        return any((k in ("$ref", "$dynamicRef", "$recursiveRef")
                    and not str(x).startswith("#")) or external(x) for k, x in v.items())
    return False


def check_schema(contract, result, errors, warnings):
    if external(contract):
        warnings.append("External schema references disabled. Check schema manually.")
        return False
    try:
        from jsonschema.validators import validator_for
        validator = validator_for(contract, default=None) if "$schema" in contract else validator_for(contract)
        validator.check_schema(contract)
        for issue in validator(contract).iter_errors(result):
            if issue.validator == "required" and not issue.path and len(issue.schema_path) == 1:
                continue  # explicit top-level list checked separately
            location = "/" + "/".join(map(str, issue.path))
            errors.append(f"{location} [{issue.validator}] {issue.message[:220]}")
        return True
    except ImportError:
        warnings.append("jsonschema unavailable. Check types and nested conditions manually.")
    except Exception as exc:
        warnings.append(f"Schema not fully checked ({type(exc).__name__}). Review manually.")
    return False


def inspect_contract(contract, result, errors, warnings):
    required, review = set(), set()
    checked = False
    if isinstance(contract, list):
        contract = {"fields": contract}
    if not isinstance(contract, dict) or not contract:
        warnings.append("Missing or descriptive output_contract. Check original task.")
        return [], ["output_contract"], False

    explicit = any(isinstance(contract.get(k), list) for k in ("required", "required_fields"))
    for key in ("required", "required_fields", "fields", "properties"):
        if key not in contract:
            continue
        spec = contract[key]
        if isinstance(spec, dict):
            for name, item in spec.items():
                if item is True and key in ("required", "required_fields"):
                    required.add(name)
                elif isinstance(item, dict) and item.get("required") is True:
                    required.add(name)
                elif name not in result:
                    review.add(name)
        elif isinstance(spec, list):
            for i, item in enumerate(spec):
                row = item if isinstance(item, dict) else {}
                name = row.get("name", row.get("field", row.get("key", item)))
                declared = key in ("required", "required_fields") or row.get("required") is True
                if not isinstance(name, str) or (not declared and not re.fullmatch(r"[\w.-]+", name)):
                    review.add(f"{key}[{i}]")
                elif declared or (not explicit and row.get("required", True) is True
                                  and row.get("optional") is not True):
                    required.add(name)
                elif name not in result and "required" not in row and "optional" not in row:
                    review.add(name)
        else:
            review.add(key)

    for name in sorted(required - result.keys()):
        errors.append(f"Missing required field: {name}")
    schema_keys = {"$schema", "$ref", "properties", "type", "allOf", "anyOf",
                   "oneOf", "if", "not", "additionalProperties", "dependentRequired"}
    if schema_keys & contract.keys():
        checked = check_schema(contract, result, errors, warnings)
    known = {"fields", "required", "required_fields", "properties"} | schema_keys
    if checked:
        known.update({"$id", "$defs", "definitions", "title", "description", "then", "else",
                      "minProperties", "maxProperties", "patternProperties", "dependencies"})
    review.update(contract.keys() - known)
    review.difference_update(required)
    if review:
        warnings.append("Check review_keys against task. Unlisted or optional fields are not mandatory.")
    if not (checked or required or review):
        warnings.append("No explicit result requirements found. Check original task.")
    return sorted(required), sorted(review), checked


def check(case_path, result_path, artifacts):
    case, result = load_json(case_path), load_json(result_path)
    errors, warnings, files = [], [], []
    a, b = case.get("case_id"), result.get("case_id")
    if a is None or (isinstance(a, str) and not a.strip()) or type(a) is not type(b) or a != b:
        errors.append("Missing or mismatched case_id")
    fields, review, schema = inspect_contract(case.get("output_contract"), result, errors, warnings)
    base = result_path.parent.resolve(strict=True)
    for name in dict.fromkeys(artifacts):
        try:
            entry = artifact(base, name)
            files.append(entry)
            if not entry["bytes"]:
                warnings.append(f"Empty artifact: {name}")
        except (ValueError, OSError, RuntimeError) as exc:
            errors.append(f"Artifact {name}: {exc}")
    return dict(status="error" if errors else "warning" if warnings else "ok",
                errors=errors, warnings=warnings, required_fields=fields,
                review_keys=review, schema_checked=schema, artifacts=files)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        p = Parser(description=__doc__)
        p.add_argument("case", type=Path)
        p.add_argument("result", type=Path)
        p.add_argument("--artifacts", nargs="+", default=[])
        args = p.parse_args()
        report = check(args.case, args.result, args.artifacts)
    except (ValueError, OSError, RuntimeError) as exc:
        report = {"status": "error", "errors": [str(exc)]}
    print(json.dumps(report, ensure_ascii=False))
    sys.exit(int(report["status"] == "error"))


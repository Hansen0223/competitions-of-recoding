"""Recover missing logical paths in a separate tree, by expected bytes or documented mapping."""
import argparse
from collections import defaultdict
from pathlib import Path
import json
import re
import sys
from vault import copy_checked, digest, inside, link, now, read, read_checks, rows, separate


def recover(root, expected, dest):
    separate(root, dest)
    if link(dest) or not isinstance(expected, list) or not expected:
        raise ValueError("use a real, separate destination and a nonempty expectation list")
    checks = read_checks(root)
    if digest(inside(root, "manifest.jsonl")) != checks["manifest.jsonl"]:
        raise ValueError("manifest checksum failed")
    by_hash, by_id, by_name, by_path = defaultdict(list), {}, defaultdict(list), {}
    for r in rows(root / "manifest.jsonl"):
        by_path[r["source"]] = r
        if r.get("stored") and checks.get(r["stored"]) == r["sha256"]:
            by_hash[r["sha256"]].append(r)
            by_id[r["id"]] = r
            for key in [r["source"], Path(r["source"]).name, *r["aliases"]]:
                by_name[key.casefold()].append(r["id"])
    dest.mkdir(exist_ok=True, parents=True)
    results, used = [], set()
    for request in expected:
        entry = dict(request=request, time=now(), status="unresolved")
        results.append(entry)
        try:
            target = request["path"]
            dst = inside(dest, target)
            if target.casefold() in used:
                raise ValueError("repeated target, check request")
            used.add(target.casefold())
            h = str(request.get("sha256") or "").lower()
            if h and not re.fullmatch("[0-9a-f]{64}", h):
                raise ValueError("invalid expected SHA-256")
            existing = by_path.get(target, {})
            entry["prior"] = {"present":bool(existing), "sha256":existing.get("sha256"),
                              "status":existing.get("status")}
            if not request.get("evidence"):
                raise ValueError("supply evidence for the expected path and identity")
            chosen = request.get("from_id")
            if chosen:
                if chosen not in by_id:
                    raise ValueError("source ID unavailable")
                record = by_id[chosen]
                if h and record["sha256"] != h:
                    raise ValueError("specified record contradicts expected digest")
                h = record["sha256"]
                entry["basis"] = "explicit_source_and_checksum" if request.get("sha256") else "documented_source_only"
            elif h and by_hash.get(h):
                record = by_hash[h][0]
                entry["basis"] = "expected_checksum"
            else:
                entry["possible_ids"] = sorted(set(by_name.get(target.casefold(), []) +
                                                   by_name.get(Path(target).name.casefold(), [])))
                raise ValueError("no verified match; filenames and aliases alone do not authorize recovery")
            entry.update(sha256=h, equivalent_ids=[r["id"] for r in by_hash[h]],
                         from_id=record["id"], stored=record["stored"], source=record["source"])
            src = inside(root,record["stored"])
            if digest(src) != h:
                raise ValueError("stored bytes changed")
            entry.update(action=copy_checked(src,dst,h), after_sha256=digest(dst))
            if entry["after_sha256"] != h:
                raise ValueError("restored bytes changed")
            entry["status"] = "ok"
        except (KeyError, TypeError, AttributeError, OSError, ValueError) as e:
            entry["problem"] = str(e)
            entry["next"] = "resolve against the authoritative ledger and a verified copy; use an empty destination"
    ok = sum(e["status"]=="ok" for e in results)
    return dict(status="ok" if ok == len(results) else "partial", requested=len(results),
                verified=ok, unresolved=len(results)-ok, results=results)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("root", "expected", "destination", "report"):
        p.add_argument(key, type=Path)
    a = p.parse_args()
    try:
        if any(a.report.resolve().is_relative_to(d.resolve()) for d in (a.root,a.destination)):
            raise ValueError("write a new report outside both trees")
        a.report.parent.mkdir(parents=True,exist_ok=True)
        with a.report.open("x",encoding="utf-8") as f:
            result = recover(a.root,read(a.expected),a.destination)
            json.dump(result,f,ensure_ascii=False,indent=2)
        print(json.dumps({k:v for k,v in result.items() if k!="results"}))
        sys.exit(0 if result["status"]=="ok" else 2)
    except Exception as exc:
        print(json.dumps(dict(status="error",problem=str(exc)),ensure_ascii=False))
        sys.exit(1)

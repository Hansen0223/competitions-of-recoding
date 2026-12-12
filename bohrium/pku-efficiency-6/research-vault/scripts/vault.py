"""Auditable research file store. All paths in manifests are relative to their stated root."""
import argparse
import csv
import difflib
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tempfile
import unicodedata
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from string import Formatter

from extract import extract
import search

BLOCK = 1024 * 1024
DEFAULT = "{role}/{kind}/{name}"
VERSION = "1.0"
def now():
    return datetime.now(timezone.utc).isoformat()

def js(x):
    return json.dumps(x, ensure_ascii=False, sort_keys=True, allow_nan=False)

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else stream_hash(f)

def stream_hash(f):
    h = hashlib.sha256()
    for buf in iter(lambda: f.read(BLOCK), b""):
        h.update(buf)
    return h.hexdigest()

def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                     dir=path.parent, delete=False) as f:
        try:
            if isinstance(data, (dict, list)):
                f.write(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
            else:
                for row in data:
                    f.write(js(row) + "\n")
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            f.close()
            Path(f.name).unlink(missing_ok=True)
            raise
    os.replace(f.name, path)

def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))

def rows(path):
    with path.open(encoding="utf-8-sig") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)

def log(path, event, **details):
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(js(dict(time=now(), event=event, **details)) + "\n")
        f.flush()

def rel(s):
    if not isinstance(s, str) or not s or s.startswith(("/", "\\")) or "\\" in s or \
       any(p in ("", ".", "..") or ":" in p or "\0" in p for p in s.split("/")):
        raise ValueError(f"unsafe path: {s!r}")
    return PurePosixPath(s)

def inside(root, s):
    p = root / rel(s)
    if not p.resolve().is_relative_to(root.resolve()) or any(link(x) for x in (p, *p.parents) if x != root.parent and x.is_relative_to(root)):
        raise ValueError(f"path escapes root or uses link: {s}")
    return p

def link(path):
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()

def separate(a, b):
    a, b = a.resolve(), b.resolve()
    if a.is_relative_to(b) or b.is_relative_to(a):
        raise ValueError("use separate input and output trees")

def inventory(base):
    """Never follow symlinks. Failed directories are evidence, not empty subtrees."""
    if link(base) or not base.is_dir():
        raise ValueError("source must be a real directory")
    todo = [base]
    while todo:
        p = todo.pop()
        name = p.relative_to(base).as_posix()
        row = dict(source=name, type="unknown")
        try:
            st = p.lstat()
            row.update(mode=stat.filemode(st.st_mode), mtime_ns=st.st_mtime_ns,
                       readable=os.access(p, os.R_OK), size=st.st_size)
            if link(p):
                row.update(type="link", problem="link not followed")
            elif stat.S_ISDIR(st.st_mode):
                row.update(type="directory")
                entries = sorted(p.iterdir(), key=lambda x: x.name)
                row.update(children=len(entries))
                todo.extend(reversed(entries))
            elif stat.S_ISREG(st.st_mode):
                row.update(type="file", sha256=digest(p))
                after = p.stat()
                if (after.st_size, after.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
                    row.update(problem="source changed during hashing")
            else:
                row.update(type="special", problem="special file not opened")
        except OSError as e:
            row.update(problem=f"{type(e).__name__}: {e.strerror}")
        yield row

def safe(s):
    s = unicodedata.normalize("NFC", str(s or "unknown"))
    s = re.sub(r'[\x00-\x1f\\/:*?"<>|]', "_", s).strip(" .") or "unknown"
    if re.fullmatch(r"(?i:con|prn|aux|nul|com\d|lpt\d)(\..*)?", s):
        s = "_" + s
    if len(s.encode()) > 155:
        s = s.encode()[:122].decode("utf-8", "ignore") + "~" + hashlib.sha256(s.encode()).hexdigest()[:10] + Path(s).suffix[:5]
    return s

def destination(template, rec):
    fields = {**rec["meta"], **rec, "name":PurePosixPath(rec["source"]).name,
              "stem":PurePosixPath(rec["source"]).stem, "sha12":rec["sha256"][:12]}
    vals = {}
    for _, key, spec, conv in Formatter().parse(template):
        if key is not None:
            if not re.fullmatch(r"[\w-]+", key) or spec or conv:
                raise ValueError("template expects simple field names")
            vals[key] = safe(fields.get(key))
    return "/".join(safe(p) for p in rel(template.format_map(vals)).parts)

def allocate(wanted, sha, used):
    name = PurePosixPath(wanted)
    current = name
    for i in range(10000):
        key = str(current).casefold()
        if key not in used or used[key] == sha:
            used[key] = sha
            return str(current)
        current = name.with_name(f"{name.stem}~{sha[:12]}{('-'+str(i)) if i else ''}{name.suffix}")
    raise ValueError("too many collisions")

def copy_checked(src, dst, sha):
    """Write a private sibling first. Never replace an existing destination."""
    if link(src) or not src.is_file() or link(dst):
        raise ValueError("missing or unsafe source/destination")
    if dst.exists():
        if not dst.is_file() or digest(dst) != sha:
            raise ValueError("target exists with different contents; choose an empty location")
        return "verified_existing"
    dst.parent.mkdir(exist_ok=True, parents=True)
    if shutil.disk_usage(dst.parent).free < src.stat().st_size:
        raise OSError("insufficient free space")
    with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as tmp:
        part = Path(tmp.name)
    try:
        shutil.copyfile(src, part)
        if digest(part) != sha:
            raise ValueError("copy digest mismatch; recheck source")
        try:
            os.link(part, dst)
        except FileExistsError:
            raise
        except OSError:
            with part.open("rb") as f, dst.open("xb") as g:
                shutil.copyfileobj(f, g, BLOCK)
        if digest(dst) != sha:
            raise ValueError("read-back digest mismatch")
        return "copied"
    finally:
        part.unlink(missing_ok=True)

def mapping(path):
    if not path:
        return {}, {}
    config = read(path)
    if not isinstance(config, dict) or set(config) - {"files","template","events","case_id","field_map"}:
        raise ValueError("unknown plan format or key")
    plan = config.get("files", {})
    if not isinstance(plan, dict):
        raise ValueError("files must map exact relative source paths to objects")
    for key, item in plan.items():
        rel(key)
        if not isinstance(item, dict) or set(item) - {"id","aliases","role","group","version","target","meta","evidence","sha256","parent","relation","note"}:
            raise ValueError(f"unknown mapping field in {key}")
        if not isinstance(item.get("aliases", []), list) or not all(isinstance(a, str) for a in item.get("aliases", [])):
            raise ValueError("aliases must be strings in an array")
        if not isinstance(item.get("meta", {}), dict) or not isinstance(item.get("evidence", {}), dict):
            raise ValueError("meta and evidence must be objects")
        for k in ("id","role","group","version","parent","relation","note","sha256","target"):
            if k in item and not isinstance(item[k], str):
                raise ValueError(f"{key}: {k} must be a string")
        if "target" in item:
            rel(item["target"])
    ids = [v["id"] for v in plan.values() if "id" in v]
    if not all(ids) or len(set(ids)) != len(ids):
        raise ValueError("assign unique file ids; use group for a shared work identifier")
    return config, plan

def overlay(base, config, plan):
    """Explicit joins only. Keep ambiguous rows visible without selecting a winner."""
    issues = []
    for spec in config.get("field_map", []):
        name = spec["table"]
        table = inside(base, name)
        with table.open(encoding=spec.get("encoding","utf-8-sig"), newline="") as f:
            reader = csv.DictReader(f, delimiter=spec.get("delimiter",","))
            if not {spec["key"], *spec["columns"]}.issubset(reader.fieldnames or ()):
                raise ValueError(f"columns absent in {name}")
            for n, row in enumerate(reader, 2):
                key = row[spec["key"]]
                try:
                    rel(key)
                except ValueError:
                    issues.append({"table":name,"row":n,"problem":"invalid or missing path key"})
                    continue
                opts = plan.setdefault(key, {})
                for col, field in spec["columns"].items():
                    v = (row[col] or "").strip()
                    if not v:
                        continue
                    m = opts.setdefault("meta", {})
                    pos = f"{name} record {n} column {col}"
                    if field in m and m[field] != v:
                        issues.append(dict(source=key, problem="metadata conflict", field=field,
                                           prior=m[field], other=v, evidence=pos))
                    else:
                        m[field] = v
                        opts.setdefault("evidence", {}).setdefault(field, pos)
    return issues

def lineage(records, segments, events, issues):
    groups, names, aliases, sha_groups = (defaultdict(list) for _ in range(4))
    lookup = {r["id"]:r for r in records}
    links, by_id = [], {}
    for r in records:
        if r.get("stored"):
            sha_groups[r["sha256"]].append(r["id"])
            names[PurePosixPath(r["source"]).name.casefold()].append(r["id"])
            for a in r["aliases"]:
                aliases[unicodedata.normalize("NFKC", a).casefold()].append(r["id"])
            if r.get("group"):
                groups[r["group"]].append(r["id"])
    def different(mapping):
        return {k:v for k,v in mapping.items() if len({lookup[x]["sha256"] for x in v}) > 1}
    for a, ids in different(aliases).items():
        issues.append({"problem":"ambiguous alias","alias":a,"ids":ids})
    for r in records:
        if not r.get("parent"):
            continue
        p = lookup.get(r["parent"])
        if not (p and p.get("stored") and r.get("stored") and p != r and r.get("evidence", {}).get("parent")):
            issues.append({"problem":"unproven or missing predecessor","id":r["id"],"claimed":r["parent"]})
            continue
        by_id[r["id"]] = p["id"]
    for dst, src in by_id.items():
        visited, x = set(), dst
        while x in by_id and x not in visited:
            visited.add(x)
            x = by_id[x]
        if x in visited:
            issues.append({"problem":"cyclic lineage","id":dst})
            continue
        p, r = lookup[src], lookup[dst]
        same = p["sha256"] == r["sha256"]
        relation = r.get("relation", "record_predecessor")
        if same and relation in ("content_revision","revised_text"):
            issues.append({"problem":"identical bytes contradict content revision","id":dst})
            relation = "identical_bytes"
        edge = dict(predecessor=src, successor=dst, relation=relation,
                    evidence=r["evidence"]["parent"], identical_bytes=same,
                    size_delta=r["size"]-p["size"], note=r.get("note"))
        if not same:
            a,b = (segments.get(k["sha256"], []) for k in (p,r))
            if a and b:
                def lines(parts):
                    return [s for c in parts for s in c["text"].splitlines()][:400]
                edge["text_diff_excerpt"] = "\n".join(difflib.unified_diff(
                    lines(a), lines(b), src, dst, n=1, lineterm=""))[:2500] or None
                edge["scope"] = "first 400 extracted lines; at most 2500 diff characters; not a semantic verdict"
        links.append(edge)
    return dict(duplicates={k:v for k,v in sha_groups.items() if len(v)>1},
                basename_conflicts=different(names), alias_conflicts=different(aliases),
                work_groups=dict(groups), edges=links, administrative_events=events,
                rule="Same SHA-256 means identical bytes. Group, filename and mtime alone never imply succession.")

def ingest(base, root, plan_path=None, template=None):
    separate(base, root)
    config, plan = mapping(plan_path)
    template = template or config.get("template", DEFAULT)
    inv = list(inventory(base))
    fingerprint = hashlib.sha256(js([VERSION,inv,config,template]).encode()).hexdigest()
    issues = overlay(base, config, plan)
    if link(root):
        raise ValueError("output may not be a link")
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        if not (root/"state.json").is_file() or read(root/"state.json").get("fingerprint") != fingerprint:
            raise ValueError("output in use or inputs changed; choose a new snapshot directory")
        if (root/"summary.json").is_file():
            verdict = verify(root)
            if verdict["status"] != "ok":
                raise ValueError("existing snapshot damaged; verify then rebuild index or use a new destination")
            return dict(read(root/"summary.json"), replay="verified_existing")
        if any(link(p) for p in root.rglob("*")):
            raise ValueError("unsafe links in unfinished snapshot")
    write(root/"state.json", dict(fingerprint=fingerprint, version=VERSION, template=template,
                                   case_id=config.get("case_id")))
    write(root/"inventory.jsonl", iter(inv))
    journal = root/"operations.jsonl"
    log(journal,"start",fingerprint=fingerprint)
    records, used, first, segments, parsed = [], {}, {}, {}, {}
    occupied = {v["id"] for v in plan.values() if "id" in v}
    seen = set()
    for item in inv:
        if item["type"] == "directory" and not item.get("problem"):
            continue
        s = item["source"]
        opt = plan.get(s,{})
        seen.add(s)
        code = "f-" + hashlib.sha256(s.encode()).hexdigest()[:16]
        while code in occupied:
            code += "_"
        rid = opt.get("id",code)
        occupied.add(rid)
        sha = item.get("sha256")
        r = dict(item, id=rid, role=opt.get("role","material"), aliases=opt.get("aliases", []),
                 meta={}, evidence=opt.get("evidence",{}), status="pending", stored=None,
                 warnings=[])
        for k in ("version","group","parent","relation","note"):
            if k in opt:
                r[k] = opt[k]
        records.append(r)
        try:
            if item.get("problem") or not sha:
                raise ValueError(item.get("problem", "not hashed"))
            if opt.get("sha256") and sha != opt["sha256"].lower():
                r["expected_sha256"] = opt["sha256"]
                raise ValueError("expected digest mismatch; withhold until source verified")
            if sha not in parsed:
                parsed[sha] = extract(inside(base,s),s)
                segments[sha] = parsed[sha].pop("chunks")
            data = parsed[sha]
            r.update(kind=data["kind"], extracted=data["fields"], warnings=list(data["warnings"]),
                     segments=len(segments[sha]))
            for field, value in opt.get("meta",{}).items():
                if not r["evidence"].get(field):
                    r["warnings"].append(f"unverified mapping: {field}")
                    r.setdefault("unverified",{})[field] = value
                    continue
                r["meta"][field] = value
                raw = r["extracted"].get(field)
                if raw and str(raw["value"]).strip().casefold() != str(value).strip().casefold():
                    issues.append(dict(source=s,field=field,problem="mapping and content disagree",
                                       extracted=raw, supplied=value, evidence=r["evidence"][field]))
            if sha in first and "target" not in opt:
                dst = first[sha]["stored"]
                action = "alias"
            else:
                wanted = ("/".join(safe(p) for p in rel(opt["target"]).parts)
                          if "target" in opt else destination(template, r))
                target = allocate(wanted,sha,used)
                if target != wanted:
                    r["renamed_from"] = wanted
                dst = "files/" + target
                action = copy_checked(inside(base,s), inside(root,dst), sha)
            if sha in first:
                if digest(inside(base,s)) != sha:
                    raise ValueError("alias changed during ingest")
                r["duplicate_of"] = first[sha]["id"]
            r.update(status="ok", stored=dst, action=action)
            first.setdefault(sha,r)
        except (OSError,ValueError) as e:
            r.update(status="skipped" if item.get("problem") else "failed",
                     problem=e.strerror if isinstance(e,OSError) and e.strerror else str(e))
            issues.append(dict(source=s, problem=r["problem"], action="verify input/permissions; retry in a fresh snapshot"))
        log(journal, r.get("action",r["status"]), source=s, id=rid, stored=r.get("stored"),
            sha256=sha, problem=r.get("problem"), warnings=r["warnings"])
    for s in sorted(plan.keys() - seen):
        issues.append(dict(source=s, problem="declared path absent", mapping=plan[s]))
        log(journal,"missing",source=s)
    relations = lineage(records,segments,config.get("events",[]),issues)
    sources = {i["source"]:i for i in inv if i.get("sha256")}
    for event in config.get("events",[]):
        if not isinstance(event,dict) or not event.get("evidence"):
            issues.append(dict(problem="administrative event lacks evidence",event=event))
    for name, prior in sources.items():
        try:
            info = inside(base,name).stat()
            if (info.st_size, info.st_mtime_ns) != (prior["size"], prior["mtime_ns"]):
                issues.append(dict(source=name, problem="source changed during run"))
        except (OSError,ValueError):
            issues.append(dict(source=name, problem="source unavailable at final check"))
    write(root/"relations.json", relations)
    write(root/"issues.json", issues)
    write(root/"manifest.jsonl", iter(records))
    write(root/"segments.jsonl", (dict(sha256=h,**c) for h in first for c in segments[h]))
    idx = search.build(root)
    objects = {r["stored"]:r["sha256"] for r in records if r.get("stored")}
    ok = [r for r in records if r.get("stored")]
    report = dict(case_id=config.get("case_id"), snapshot=fingerprint,
                  status="partial" if issues or not ok or any(r["warnings"] for r in ok) else "ok",
                  input_files=sum(i["type"]=="file" for i in inv), records=len(records),
                  indexed_records=idx["records"], stored_records=len(ok), unique_contents=len(first),
                  physical_copies=len(objects), duplicates=len(ok)-len(first), issues=len(issues),
                  extraction_or_field_review=sum(bool(r["warnings"]) for r in ok),
                  content_bytes=sum(r["size"] for r in first.values()),
                  physical_bytes=sum((root/f).stat().st_size for f in objects),
                  collision_renames=sum("renamed_from" in r for r in ok))
    log(journal,"finalize",summary=report)
    files = ["state.json","inventory.jsonl","operations.jsonl","manifest.jsonl",
             "segments.jsonl","relations.json","issues.json"]
    checks = {f:digest(root/f) for f in files}
    checks.update(objects)
    write(root/"checksums.json", checks)
    report["checksums_sha256"] = digest(root/"checksums.json")
    write(root/"summary.json", report)
    return report

def read_checks(root):
    if link(root) or digest(inside(root,"checksums.json")) != read(inside(root,"summary.json"))["checksums_sha256"]:
        raise ValueError("checksum ledger changed")
    return read(root/"checksums.json")

def verify(root, base=None):
    checks = read_checks(root)
    failed = []
    for s,h in checks.items():
        try:
            if digest(inside(root,s)) != h:
                failed.append(dict(path=s, problem="changed"))
        except (OSError, ValueError) as e:
            failed.append(dict(path=s, problem=type(e).__name__))
    extras = []
    if (root/"files").exists():
        extras = [f.relative_to(root).as_posix() for f in (root/"files").rglob("*")
                  if (link(f) or f.is_file()) and f.relative_to(root).as_posix() not in checks]
    try:
        idx = search.check(root)
    except Exception as e:
        idx = dict(status="error", problem=str(e), recovery="rebuild from verified ledgers")
        failed.append(dict(path="index.sqlite", problem="index unavailable or stale"))
    if base:
        before = {r["source"]:r for r in rows(inside(root,"inventory.jsonl"))}
        after = {r["source"]:r for r in inventory(base)}
        for key in sorted(before.keys() | after.keys()):
            if before.get(key) != after.get(key):
                failed.append(dict(source=key, problem="changed source inventory"))
    return dict(status="partial" if failed or extras else "ok", checked=len(checks), problems=failed,
                extra_files=extras, index=idx, source_rechecked=bool(base),
                ingest_status=read(root/"summary.json")["status"])

def restore(root, out, ids=None, target=None):
    separate(root,out)
    if link(out):
        raise ValueError("restore location must not be a link")
    checks = read_checks(root)
    if digest(inside(root,"manifest.jsonl")) != checks["manifest.jsonl"]:
        raise ValueError("manifest changed")
    items = list(rows(root/"manifest.jsonl"))
    if target and (not ids or len(ids)!=1):
        raise ValueError("use --as with exactly one --id")
    selected = set(ids or ())
    if selected - {r["id"] for r in items}:
        raise ValueError("unknown restoration id")
    out.mkdir(parents=True, exist_ok=True)
    results = []
    for r in items:
        if selected and r["id"] not in selected:
            continue
        s = target or r["source"]
        entry = dict(id=r["id"], target=s, stored=r.get("stored"), sha256=r.get("sha256"), time=now())
        try:
            if not r.get("stored") or checks.get(r["stored"]) != r["sha256"]:
                raise ValueError("file unavailable")
            src = inside(root,r["stored"])
            if digest(src) != r["sha256"]:
                raise ValueError("archived copy failed integrity check")
            dst = inside(out,s)
            entry.update(action=copy_checked(src,dst,r["sha256"]), verified=True, restored_sha256=digest(dst))
        except (OSError,ValueError) as e:
            entry.update(verified=False, problem=str(e), recovery="find a verified source or restore to a clean path")
        results.append(entry)
    return dict(status="ok" if results and all(i["verified"] for i in results) else "partial",
                restored=sum(i["verified"] for i in results), results=results)

def pack(root, target):
    if target.resolve().is_relative_to(root.resolve()):
        raise ValueError("write archive outside snapshot")
    if verify(root)["status"] != "ok":
        raise ValueError("integrity problems; verify before packing")
    files = dict(read_checks(root))
    for k in ("summary.json","checksums.json","index.sqlite"):
        files[k] = digest(inside(root,k))
    with zipfile.ZipFile(target, "x", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
        for key in sorted(files):
            z.write(inside(root,key), key)
    with zipfile.ZipFile(target) as z:
        if set(z.namelist()) != set(files):
            raise ValueError("package membership mismatch")
        for k,v in files.items():
            with z.open(k) as stream:
                if stream_hash(stream) != v:
                    raise ValueError(f"archive mismatch: {k}")
    return dict(status="ok", snapshot_status=read(root/"summary.json")["status"],
                files=len(files), sha256=digest(target), size=target.stat().st_size)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    commands = ap.add_subparsers(dest="verb",required=True)
    for verb in ("scan","ingest","verify","restore","pack"):
        p = commands.add_parser(verb)
        if verb in ("scan","ingest"):
            p.add_argument("source",type=Path)
        if verb != "scan":
            p.add_argument("root",type=Path)
        if verb == "ingest":
            p.add_argument("--plan",type=Path)
            p.add_argument("--template")
        if verb == "verify":
            p.add_argument("--source",type=Path)
        if verb in ("restore","pack"):
            p.add_argument("destination",type=Path)
        if verb == "restore":
            p.add_argument("--id", action="append")
            p.add_argument("--as", dest="target")
        p.add_argument("--report",type=Path,help="new JSON, outside snapshot and source")
    a = ap.parse_args()
    if a.report:
        for key in ("source","root","destination"):
            if getattr(a,key,None) and a.report.resolve().is_relative_to(getattr(a,key).resolve()):
                raise ValueError("keep report outside data directories")
        if a.report.exists() or link(a.report):
            raise ValueError("report already exists")
    if a.verb == "scan":
        inv = list(inventory(a.source))
        data = dict(status="partial" if any(r.get("problem") for r in inv) else "ok", inventory=inv)
    elif a.verb == "ingest":
        data = ingest(a.source, a.root, a.plan, a.template)
    elif a.verb == "verify":
        data = verify(a.root, a.source)
    elif a.verb == "restore":
        data = restore(a.root, a.destination, a.id, a.target)
    else:
        data = pack(a.root,a.destination)
    if a.report:
        a.report.parent.mkdir(parents=True, exist_ok=True)
        with a.report.open("x",encoding="utf-8") as f:
            f.write(json.dumps(data,ensure_ascii=False,indent=2)+"\n")
        print(js({"report":str(a.report),"status":data["status"]}))
    else:
        print(js(data))
    return 0 if data["status"] == "ok" else 2

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        sys.exit(main())
    except Exception as exc:
        print(js({"status":"error","error":type(exc).__name__,"detail":str(exc)}), file=sys.stderr)
        sys.exit(1)

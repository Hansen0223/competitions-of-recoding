"""Build and query an offline evidence index. Python >= 3.10, stdlib only.

    python search.py build ROOT
    python search.py check ROOT
    python search.py query ROOT '别名 "phase separation"' --limit 5
    python search.py batch ROOT questions.json --out hits.json

ROOT contains manifest.jsonl and segments.jsonl. Only index.sqlite is replaced.
A batch is an array of {"id": ..., "query": "..."} objects. All whitespace-
separated terms must occur in one SHA-256 group. Quote a contiguous phrase.
Search across records is deliberate: a filename on one copy can lead to a
passage shared by all. Administrative fields are not evidence of paper claims.
Quotes retain the original string. Spans are zero-based, end-exclusive within
the located field or segment. CLI failures emit JSON and return a nonzero code.
"""

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import unicodedata


FORMAT = "library-evidence-1"
SOURCES = ("manifest.jsonl", "segments.jsonl")
SCHEMA = """
CREATE TABLE records(sha TEXT, payload TEXT);
CREATE INDEX by_hash ON records(sha);
CREATE TABLE fields(sha TEXT, owner INTEGER, kind TEXT, locator TEXT, raw TEXT, norm TEXT);
CREATE INDEX by_doc ON fields(sha);
CREATE TABLE postings(token TEXT, sha TEXT, PRIMARY KEY(token, sha));
CREATE TABLE info(payload TEXT);
"""


def _json(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _norm(s):
    return " ".join(unicodedata.normalize("NFKC", s).casefold().split())


def _tokens(s):
    # ASCII identifiers and overlapping Han bigrams narrow the candidates.
    # Recheck literal text afterwards, including punctuation and word boundaries.
    yield from re.findall(r"[a-z0-9]+", s)
    for han in re.findall(r"[\u3400-\u9fff]{2,}", s):
        for i in range(len(han) - 1):
            yield han[i:i+2]


def _leaves(v, loc):
    if isinstance(v, (list, dict)):
        for key, val in (enumerate(v) if isinstance(v, list) else v.items()):
            child = str(key).replace("~", "~0").replace("/", "~1")
            yield from _leaves(val, loc + "/" + child)
    elif v is not None:
        yield loc, str(v)


def _hash(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected regular file: {path.name}")
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for b in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def _rows(path, digests):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for n, line in enumerate(stream, 1):
            h.update(line)
            if not line.strip():
                continue
            try:
                obj = json.loads(line.decode("utf-8-sig"))
                if not isinstance(obj, dict):
                    raise ValueError("Expected object")
            except ValueError as err:
                raise ValueError(f"{path.name}:{n}: {err}") from err
            yield n, obj
    if digests[path.name] != h.hexdigest():
        raise ValueError(f"{path.name} changed while indexing")


def _digest(db):
    # SQLite integrity_check alone cannot detect a clean SQL edit.
    h = hashlib.sha256()
    for table in ("records", "fields", "postings"):
        h.update(table.encode())
        for row in db.execute("SELECT * FROM " + table + " ORDER BY rowid"):
            h.update(_json(row).encode() + b"\n")
    return h.hexdigest()


def _populate(db, root):
    inputs = {name: _hash(root / name) for name in SOURCES}
    docs = set()
    records = skipped = segments = unlinked = 0

    def field(sha, owner, kind, loc, raw):
        norm = _norm(raw)
        if norm:
            db.execute("INSERT INTO fields VALUES (?,?,?,?,?,?)",
                       (sha, owner, kind, loc, raw, norm))
            db.executemany("INSERT OR IGNORE INTO postings VALUES (?,?)",
                           ((token, sha) for token in sorted(set(_tokens(norm)))))

    for n, record in _rows(root / SOURCES[0], inputs):
        sha = str(record.get("sha256") or "").lower()
        if not sha or not record.get("stored"):
            skipped += 1
            continue
        if not re.fullmatch("[0-9a-f]{64}", sha):
            raise ValueError(f"manifest.jsonl:{n}: invalid sha256")
        owner = db.execute("INSERT INTO records VALUES (?,?)", (sha, _json(record))).lastrowid
        records += 1
        docs.add(sha)
        for kind in ("id", "source", "stored", "sha256", "aliases", "group",
                     "version", "role", "meta"):
            for loc, value in _leaves(record.get(kind), "/" + kind):
                field(sha, owner, kind, loc, value)
        for key, obj in (record.get("extracted") or {}).items():
            if isinstance(obj, dict) and obj.get("value") is not None:
                for loc, value in _leaves(obj["value"], "/extracted/" + key + "/value"):
                    field(sha, owner, "extracted", loc, value)

    for n, seg in _rows(root / SOURCES[1], inputs):
        sha = str(seg.get("sha256") or "").lower()
        if sha not in docs:
            unlinked += 1
            continue
        if not isinstance(seg.get("text"), str) or not seg.get("locator"):
            raise ValueError(f"segments.jsonl:{n}: expected text and locator")
        if seg["text"].strip():
            field(sha, None, "text", _json(seg["locator"]), seg["text"])
            segments += 1

    return dict(status="ok", format=FORMAT, inputs=inputs, records=records,
                documents=len(docs), skipped=skipped, segments=segments,
                unlinked_segments=unlinked, content_sha256=_digest(db))


def _check(db, root):
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
        raise ValueError("Damaged index, rebuild it")
    row = db.execute("SELECT payload FROM info").fetchone()
    if not row or (data := json.loads(row[0])).get("format") != FORMAT:
        raise ValueError("Unknown index format, rebuild it")
    if data["inputs"] != {k: _hash(root / k) for k in SOURCES}:
        raise ValueError("Stale index, rebuild it")
    if data["content_sha256"] != _digest(db):
        raise ValueError("Index contents changed, rebuild it")
    return data


def build(root):
    """Rebuild atomically from the two source ledgers, never from old hits."""
    root = Path(root)
    target = root / "index.sqlite"
    if target.is_symlink():
        raise ValueError("Refusing symlink index")
    fd, name = tempfile.mkstemp(prefix=".search-", dir=root)
    os.close(fd)
    tmp = Path(name)
    try:
        with closing(sqlite3.connect(tmp)) as db:
            db.execute("PRAGMA temp_store=MEMORY")
            db.executescript(SCHEMA)
            data = _populate(db, root)
            db.execute("INSERT INTO info VALUES (?)", (_json(data),))
            db.commit()
            _check(db, root)
        os.replace(tmp, target)
        return data
    finally:
        tmp.unlink(missing_ok=True)


def _open(root):
    p = root / "index.sqlite"
    if p.is_symlink() or not p.is_file():
        raise ValueError("Missing or linked index, build it first")
    return sqlite3.connect(p.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)


def check(root):
    """Verify index integrity and both ledger fingerprints, not library bytes."""
    root = Path(root)
    with closing(_open(root)) as db:
        return _check(db, root)


def _pattern(term):
    left = r"(?<![0-9a-z])" if re.match("[0-9a-z]", term) else ""
    right = r"(?![0-9a-z])" if re.search("[0-9a-z]$", term) else ""
    return re.compile(left + re.escape(term) + right)


def _clip(raw, start, end):
    # Map normalized offsets back to raw text, including full-width characters.
    def original(pos):
        lo, hi = 0, len(raw)
        while lo < hi:
            mid = (lo + hi) // 2
            if len(_norm(raw[:mid])) < pos:
                lo = mid + 1
            else:
                hi = mid
        return lo
    a = max(0, original(start) - 95)
    b = min(len(raw), original(end) + 155)
    return {"quote": raw[a:b], "span": [a, b]}


def _lookup(db, query, limit):
    if not isinstance(query, str) or not query.strip() or len(query) > 2048:
        raise ValueError("Supply 1–2048 characters of search terms")
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be 1–1000")
    terms = list(dict.fromkeys(_norm(a or b) for a, b in
                               re.findall(r'"([^"]+)"|([^\s"]+)', query)))
    terms = [s for s in terms if s]
    if not 1 <= len(terms) <= 64:
        raise ValueError("Supply 1–64 terms, quote longer phrases")
    patterns = [_pattern(term) for term in terms]
    whole = _norm(query.strip().strip('"'))
    keys = sorted(set(_tokens(" ".join(terms))))[:64]
    if keys:
        sql = ("SELECT sha FROM postings WHERE token IN (" + ",".join("?" * len(keys))
               + ") GROUP BY sha HAVING count(*)=?")
        candidates = db.execute(sql, [*keys, len(keys)])
    else:
        candidates = db.execute("SELECT DISTINCT sha FROM records")
    hits = []
    for (sha,) in candidates:
        winners = {}
        context = []
        rows = db.execute("SELECT rowid,owner,kind,locator,raw,norm FROM fields WHERE sha=? "
                          "AND (" + " OR ".join("instr(norm,?)>0" for _ in terms)
                          + ") ORDER BY rowid", [sha, *terms])
        for no, owner, kind, loc, raw, norm in rows:
            matches = [(i, m) for i, pat in enumerate(patterns) if (m := pat.search(norm))]
            if not matches:
                continue
            # Prefer a single passage with multiple terms and exact identity matches.
            weight = (20 if (norm in terms or norm == whole) and kind != "text" else 0)
            weight += 6 * len(matches) + (4 if kind == "text" else 2 if kind == "meta" else 3)
            for i, m in matches:
                item = (weight, no, owner, kind, loc, raw, m.start(), m.end())
                if i not in winners or winners[i][0] < weight:
                    winners[i] = item
                if kind == "text" and i == matches[0][0]:
                    context.append(item)
        if len(winners) != len(terms):
            continue
        ids = {i: json.loads(r) for i, r in db.execute(
            "SELECT rowid,payload FROM records WHERE sha=? ORDER BY rowid", (sha,))}
        evidence = []
        selected = [winners[i] for i in range(len(terms))] + sorted(context, key=lambda x: -x[0])[:3]
        covered = {}
        for _, no, owner, kind, loc, raw, start, end in selected:
            if any(a <= start and end <= b for a, b in covered.get(no, ())):
                continue
            clip = _clip(raw, start, end)
            covered.setdefault(no, []).append((start, end))
            key = {"kind": kind, "locator": json.loads(loc) if owner is None else loc}
            if owner is not None:
                key.update(record_id=ids[owner].get("id"), source=ids[owner].get("source"))
            if any(all(e.get(k) == v for k, v in key.items()) and
                   e["span"][0] <= clip["span"][0] and e["span"][1] >= clip["span"][1]
                   and e["quote"][clip["span"][0]-e["span"][0]:clip["span"][1]-e["span"][0]] == clip["quote"]
                   for e in evidence):
                continue
            evidence.append({**key, **clip})
        hits.append(dict(sha256=sha, records=list(ids.values()), evidence=evidence,
                         rank_weight=sum(m[0] for m in winners.values())))
    hits.sort(key=lambda r: (-r["rank_weight"], r["sha256"]))
    return dict(query=query, terms=terms, status="matched" if hits else "no_match",
                total=len(hits), hits=hits[:limit])


def batch(root, questions, limit=5):
    if not isinstance(questions, list):
        raise ValueError("Expected array of {id, query}")
    result = []
    root = Path(root)
    with closing(_open(root)) as db:
        data = _check(db, root)
        for q in questions:
            if not isinstance(q, dict) or "id" not in q or "query" not in q:
                raise ValueError("Expected {id, query}")
            result.append({"id": q["id"], **_lookup(db, q["query"], limit)})
    return {"status": "ok", "index": data["content_sha256"], "results": result}


def query(root, text, limit=5):
    data = batch(root, [{"id": None, "query": text}], limit)
    row = data["results"][0]
    del row["id"]
    return {"index": data["index"], **row}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("build", "check", "query", "batch"):
        p = sub.add_parser(name)
        p.add_argument("root", type=Path)
        if name in ("query", "batch"):
            p.add_argument("value")
            p.add_argument("--limit", type=int, default=5)
            p.add_argument("--out", type=Path, help="New .json file only")
    a = parser.parse_args()
    if a.action == "batch":
        questions = json.loads(Path(a.value).read_text(encoding="utf-8-sig"))
        data = batch(a.root, questions, a.limit)
    elif a.action == "query":
        data = query(a.root, a.value, a.limit)
    else:
        data = (build if a.action == "build" else check)(a.root)
    if getattr(a, "out", None):
        if a.out.suffix.lower() != ".json":
            raise ValueError("--out requires a new .json file")
        payload = _json(data)
        with a.out.open("x", encoding="utf-8") as stream:
            stream.write(payload + "\n")
        print(_json({"status": "ok", "written": str(a.out)}))
    else:
        print(_json(data))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error) as exc:
        print(_json({"status": "error", "error": str(exc)}))
        sys.exit(1)


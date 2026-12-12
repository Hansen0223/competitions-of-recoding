"""Create a small synthetic handover and test the actual pipeline. No official cases."""
from pathlib import Path
import argparse
import hashlib
import json
import sys
import search
from reconcile import recover
from vault import digest, ingest, js, pack, restore, rows, verify, write

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def run(work):
    work.mkdir(parents=True,exist_ok=False)
    source, root = work/"inbox", work/"library"
    before = "Title: Test note\nYear: 2025\nSample K17, reading 18.3 at noon.\n"
    after = before.replace("18.3", "18.8")
    data = {
        "A/记录.txt": before, "B/记录.txt": after, "副本/另存.txt": before,
        "C/a.bib":"@article{mock,\n  title={Example only},\n  year={2025}\n}\n",
        "记录/版本.md":"A 与 B 属于同一记录，B 修正了读数，替代 A。\n另存文件是 A 的副本，曾用名为“午间观测”。\nA 的保管标签从待核改为已核，正文未改。\n",
        "数据/run 02.csv":"item,observed\nK17,18.8\n",
        "交接表.csv":"path,project\nA/记录.txt,P8\nB/记录.txt,P8\n",
        "其他/校准.txt":"校准记录，仅供演示\n", "其他/备份.txt":"校准记录，仅供演示\n",
    }
    for name, text in data.items():
        path = source/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(text.encode())
    plan = {
        "case_id":"demo-only",
        "template":"{project}/{kind}/{name}",
        "files":{
            "A/记录.txt":{"id":"a","group":"obs","version":"v1"},
            "B/记录.txt":{"id":"b","group":"obs","version":"v2","parent":"a",
                       "relation":"content_revision","evidence":{"parent":"记录/版本.md L1"}},
            "副本/另存.txt":{"id":"copy","aliases":["午间观测"],"evidence":{"aliases":"记录/版本.md L2"}},
            "交接表.csv":{"role":"ledger"},"记录/版本.md":{"role":"admin"}
        },
        "events":[{"id":"a","change":"待核 → 已核","evidence":"记录/版本.md L3"}],
        "field_map":[{"table":"交接表.csv","key":"path","columns":{"project":"project"}}]
    }
    write(work/"plan.json",plan)
    summary = ingest(source,root,work/"plan.json")
    require(summary["status"]=="ok",summary)
    result = list(rows(root/"manifest.jsonl"))
    byid = {r["id"]:r for r in result}
    require(byid["b"]["meta"]["project"]=="P8" and len(byid)==len(data),"metadata and coverage")
    require(byid["a"]["stored"]==byid["copy"]["stored"]!=byid["b"]["stored"],"byte identities")
    rels = json.loads((root/"relations.json").read_text(encoding="utf-8"))
    require(len(rels["edges"])==1 and "18.8" in rels["edges"][0]["text_diff_excerpt"],"lineage")
    require(ingest(source,root,work/"plan.json").get("replay")=="verified_existing","replay")
    query = "午间观测 K17"
    hits = search.query(root,query)
    require(hits["total"]==1 and hits["hits"][0]["sha256"]==digest(source/"A/记录.txt"),"alias search")
    write(work/"hits.json",hits)
    (root/"index.sqlite").write_bytes(b"broken demo index")
    require(verify(root)["status"]=="partial","index corruption not detected")
    search.build(root)
    require(hits==search.query(root,query),"rebuilt hits changed")
    recovery = restore(root,work/"restored")
    write(work/"restore.json",recovery)
    same = sum((work/"restored"/k).read_bytes()==v.encode() for k,v in data.items())
    require(same==len(data),"round trip")
    expected = [{"path":"遗失/午间观测.txt","sha256":hashlib.sha256(before.encode()).hexdigest(),
                 "evidence":"demo input, original A digest"}]
    write(work/"expected.json",expected)
    repair = recover(root,expected,work/"recovered")
    write(work/"repair.json",repair)
    require(repair["verified"]==1,"recovery")
    verdict = verify(root,source)
    require(verdict["status"]=="ok","verify")
    write(work/"verify.json",verdict)
    archive = pack(root,work/"library.zip")
    require(archive["status"]=="ok","archive")
    flat = {}
    for key in sorted(data):
        flat[Path(key).name]=data[key]
    flat_count = len(set(flat.values()))
    correctly_resolved = sum(flat[Path(k).name] == v for k,v in data.items())
    unique = len(set(data.values()))
    report = dict(example="synthetic, not an official evaluation", inputs=len(data),
                  original_distinct_contents=unique, basename_last_write_distinct_contents=flat_count,
                  basename_lookups_correct=correctly_resolved, basename_files=len(flat),
                  preserved_contents=summary["unique_contents"], physical_copies=summary["physical_copies"],
                  duplicate_records=summary["duplicates"], renamed=summary["collision_renames"],
                  identical_after_restore=same, restored_missing_target=repair["verified"],
                  query_groups=hits["total"], hits_equal_after_index_rebuild=True,
                  archive_entries_verified=archive["files"])
    write(work/"comparison.json",report)
    return report

if __name__=="__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_directory",type=Path)
    print(js(run(parser.parse_args().new_directory)))

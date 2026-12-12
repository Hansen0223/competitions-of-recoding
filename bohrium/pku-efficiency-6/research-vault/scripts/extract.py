"""Read-only content extraction for the local library. Locators refer to the source.
No web requests, macro execution, archive unpacking, or OCR. See warnings for gaps.
"""
import codecs
import csv
import io
import json
import posixpath
import re
import shutil
import subprocess
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from xml.etree import ElementTree as ET

MIB = 1024 * 1024
CHUNK = 1200
MAX_TEXT = 2 * MIB
MAX_SOURCE = 16 * MIB
MAX_PAGES = 500
DOI = re.compile(r"\b10\.\d{4,9}/[^\s<>\"'\u3000-\u303f\u4e00-\u9fff，；：！？]+", re.I)
LABELS = {
    "title": "title 标题 题名 题目 文献名称",
    "author": "author authors 作者",
    "year": "year 年份 发表年份 出版年",
    "date": "date 日期",
    "doi": "doi",
    "project": "project project_id project_code 项目 项目号 项目编号",
    "instrument": "instrument 仪器 仪器型号",
    "version": "version 版本 版本号",
    "keywords": "keywords 关键词 关键字",
    "journal": "journal 期刊 刊名",
    "license": "license 许可证",
}
LABELS = {v: k for k, vv in LABELS.items() for v in vv.split()}
RIS = {"TI":"title", "T1":"title", "AU":"author", "A1":"author", "PY":"year",
       "DO":"doi", "JO":"journal", "KW":"keywords"}


class Limit(Exception):
    pass


class Reader:
    def __init__(self):
        self.kind, self.chunks, self.fields, self.warnings = "unknown", [], {}, []
        self.total = 0
        self.dois = {}

    def warn(self, message):
        if message not in self.warnings:
            self.warnings.append(message)

    def field(self, key, value, loc):
        if value is None or isinstance(value, dict):
            return
        if isinstance(value, list):
            if any(isinstance(x, (dict, list)) for x in value):
                return
            value = " | ".join(map(str, value))
        val = str(value).strip()
        if not val:
            return
        if len(val) > 2000:
            self.warn(f"{key}: metadata too long; inspect {loc}")
            return
        if key == "doi":
            match = DOI.fullmatch(re.sub(r"^https?://(?:dx\.)?doi\.org/", "", val, flags=re.I))
            if not match:
                self.warn(f"Unverified DOI field at {loc}")
                return
            val = match.group()
        if key in self.fields:
            item = self.fields[key]
            if val in item["value"].split(" | "):
                return
            if len(item["value"]) + len(val) > 2000:
                self.warn(f"{key}: more values at {loc}")
                return
            if key not in ("author", "keywords"):
                self.warn(f"{key}: multiple values; reconcile before use")
            val, loc = item["value"] + " | " + val, item["source"] + "; " + loc
        self.fields[key] = {"value": val, "source": loc}

    def add(self, loc, text):
        text = text.strip()
        if not text:
            return
        for n in range(0, len(text), CHUNK):
            part = text[n:n+CHUNK]
            here = loc if len(text) <= CHUNK else f"{loc} chars {n+1}-{n+len(part)}"
            if self.total + len(part) > MAX_TEXT or len(self.chunks) >= 12000:
                raise Limit("Index truncated at 2 Mi characters or 12000 chunks")
            self.chunks.append({"locator": here, "text": part})
            self.total += len(part)
        for m in DOI.finditer(text):
            # May be a reference to another paper. Never promote it to a primary DOI.
            val = m.group()[:256].rstrip(".,;:]}*")
            while val.endswith(")") and val.count(")") > val.count("("):
                val = val[:-1]
            if len(self.dois) < 12:
                self.dois.setdefault(val, loc)

    def lines(self, text, prefix=""):
        pending, size, start, end = [], 0, 0, 0
        for i, line in enumerate(io.StringIO(text, newline=None), 1):
            if pending and (size + len(line) > CHUNK or not line.strip()):
                self.add(f"{prefix}L{start}-L{end}", "".join(pending))
                pending, size = [], 0
            if line.strip():
                if not pending:
                    start = i
                pending.append(line)
                size += len(line)
                end = i
        if pending:
            self.add(f"{prefix}L{start}-L{end}", "".join(pending))

    def plain(self, text, ext):
        self.kind = "markdown" if ext in (".md", ".markdown") else "text"
        if re.search(r"(?m)^TY  - ", text):
            self.kind = "ris"
        elif re.search(r"(?mi)^\s*@\w+\s*[({]", text):
            self.kind = "bibtex"
        multi = len(re.findall(r"(?mi)^(?:TY  - |[ \t]*@\w+\s*[({])", text)) > 1
        if multi:
            self.warn("Multiple bibliography records; fields retained in individual lines")
        for i, line in enumerate(io.StringIO(text, newline=None), 1):
            if multi or i > 40:
                break
            if len(line) > 4096:
                continue
            loc = f"L{i}"
            s = line.strip()
            if self.kind == "ris" and s[2:6] == "  - " and s[:2] in RIS:
                self.field(RIS[s[:2]], s[6:], loc)
            elif self.kind == "bibtex":
                m = re.fullmatch(r'(\w+)\s*=\s*["{](.*?)["}],?', s)
                if m and m[1].lower() in LABELS:
                    self.field(LABELS[m[1].lower()], m[2], loc)
            else:
                m = re.fullmatch(r"\*{0,2}([\w-]{1,32})\*{0,2}\s*[:：]\s*\*{0,2}(.+)", s)
                if m and m[1].lower() in LABELS:
                    self.field(LABELS[m[1].lower()], m[2], loc)
                if s.startswith("# ") and "title_candidate" not in self.fields:
                    self.field("title_candidate", s[2:], loc)
        self.lines(text)

    def structured(self, text, ext):
        def distinct(pairs):
            obj = dict(pairs)
            if len(obj) != len(pairs):
                raise ValueError("Repeated JSON key")
            return obj

        if ext in (".jsonl", ".ndjson"):
            self.kind = "jsonl"
            for i, line in enumerate(io.StringIO(text), 1):
                if line.strip():
                    self.add(f"L{i}", line)
                    try:
                        json.loads(line)
                    except (ValueError, RecursionError):
                        self.warn("Some JSONL lines are invalid; indexed raw text")
            return
        if ext == ".json" or text.lstrip().startswith(("{", "[")):
            try:
                obj = json.loads(text, object_pairs_hook=distinct)
                if re.search(r"\\u[dD][89a-fA-F][0-9a-fA-F]{2}", text):
                    # Reject unpaired UTF-16 escapes before they reach UTF-8 manifests.
                    json.dumps(obj, ensure_ascii=False).encode("utf-8")
            except (ValueError, RecursionError):
                if ext == ".json":
                    self.warn("Invalid JSON, repeated key or excessive nesting; indexed raw text")
                    self.kind = "text"
                    self.lines(text)
                    return
            else:
                self.kind = "json"

                def visit(x, ptr, depth=0):
                    if isinstance(x, (dict, list)) and x and depth < 48:
                        for k, v in x.items() if isinstance(x, dict) else enumerate(x):
                            label = str(k).replace("~", "~0").replace("/", "~1")
                            if len(label) > 1000:
                                raise Limit("JSON key too long for locator")
                            p = ptr + "/" + label
                            if not ptr and label.lower() in LABELS:
                                self.field(LABELS[label.lower()], v, p)
                            visit(v, p, depth + 1)
                    else:
                        self.add("JSON #" + ptr, ptr + " = " + json.dumps(x, ensure_ascii=False))
                visit(obj, "")
                return
        if re.search(r"<(?:!doctype\s+html|html\b|head\b|body\b)", text[:4096], re.I):
            self.kind = "html"
            parser = Html(self)
            parser.feed(text)
            parser.close()
            parser.flush()
            return
        if ext in (".csv", ".tsv"):
            self.kind = ext[1:]
            delim = "\t" if ext == ".tsv" else ","
            try:
                delim = csv.Sniffer().sniff(text[:4096], delimiters=",\t;|").delimiter
            except csv.Error:
                pass
            table = csv.reader(io.StringIO(text, newline=""), delimiter=delim, strict=True)
            last = 0
            try:
                for i, row in enumerate(table, 1):
                    self.add(f"row {i} L{last+1}-L{table.line_num}", "\t".join(row))
                    last = table.line_num
            except csv.Error:
                self.warn("CSV parse incomplete; indexed raw lines")
                self.chunks.clear()
                self.total = 0
                self.dois.clear()
                self.lines(text)
            return
        self.plain(text, ext)

    def pdf(self, path):
        self.kind = "pdf"
        if path.stat().st_size > 256 * MIB:
            raise Limit("PDF over 256 MiB; extract selected pages separately")
        try:
            try:
                import pymupdf as fitz
            except ImportError:
                import fitz  # Older PyMuPDF
        except Exception:
            pass
        else:
            try:
                with fitz.open(str(path), filetype="pdf") as doc:
                    if doc.needs_pass:
                        self.warn("PDF requires a password")
                        return
                    for key in ("title", "author", "creationDate", "modDate", "keywords"):
                        self.field("pdf_" + key, (doc.metadata or {}).get(key), "PDF Info/" + key)
                    pages = len(doc)
                    if pages > MAX_PAGES:
                        self.warn(f"PDF truncated after {MAX_PAGES} of {pages} pages")
                    for i in range(min(pages, MAX_PAGES)):
                        self.page(i+1, doc[i].get_text())
                    return
            except Limit:
                raise
            except Exception as e:
                self.warn(f"PyMuPDF {type(e).__name__}; trying pdftotext")
                self.chunks.clear()
                self.total = 0
                self.dois.clear()
        tool = shutil.which("pdftotext")
        if not tool:
            self.warn("PDF extraction unavailable; use PyMuPDF or pdftotext")
            return
        cmd = [tool, "-q", "-enc", "UTF-8", "-l", str(MAX_PAGES), str(path.resolve()), "-"]
        result = subprocess.run(cmd, capture_output=True, timeout=40, stdin=subprocess.DEVNULL)
        if result.returncode:
            self.warn(f"pdftotext exit {result.returncode}; inspect encryption or damage")
        parts = result.stdout.decode("utf-8").split("\f")
        if parts and not parts[-1].strip():
            parts.pop()
        if len(parts) >= MAX_PAGES:
            self.warn(f"Only first {MAX_PAGES} pages checked")
        for i, page in enumerate(parts, 1):
            self.page(i, page)

    def page(self, i, text):
        if text.strip():
            self.lines(text, f"p.{i} ")
        elif sum(w.startswith("No text p.") for w in self.warnings) < 12:
            self.warn(f"No text p.{i}; inspect rendering or use OCR")
        else:
            self.warn("Additional empty pages; inspect rendering or use OCR")

    def office(self, path):
        self.kind = "zip"
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            budget = 48 * MIB

            def xml(member):
                nonlocal budget
                size = z.getinfo(member).file_size
                if size > MAX_SOURCE or size > budget:
                    raise Limit(f"XML size limit reached in {member}")
                budget -= size
                data = z.read(member)
                if b"<!DOCTYPE" in data.replace(b"\0", b"").upper():
                    raise Limit("Skipped XML with DTD")
                return ET.fromstring(data)

            def val(elem):
                return "".join(x.text or "" for x in elem.iterfind(".//{*}t"))

            if "word/document.xml" in names:
                self.kind = "docx"
                for n in ["word/document.xml"] + sorted(
                    k for k in names if re.fullmatch(r"word/(?:(?:header|footer)\d+|footnotes|endnotes)\.xml", k)
                ):
                    for i, para in enumerate(xml(n).iterfind(".//{*}p"), 1):
                        self.add(f"{n} paragraph {i}", val(para))
            elif "xl/workbook.xml" in names:
                self.kind = "xlsx"
                shared = [val(x) for x in xml("xl/sharedStrings.xml")] if "xl/sharedStrings.xml" in names else []
                rels = {r.get("Id"): posixpath.normpath(posixpath.join("xl", r.get("Target", ""))).lstrip("/")
                        for r in xml("xl/_rels/workbook.xml.rels") if r.get("TargetMode") != "External"}
                for sheet in xml("xl/workbook.xml").iterfind(".//{*}sheet"):
                    rid = next((v for k, v in sheet.attrib.items() if k.endswith("}id")), "")
                    key = rels.get(rid, "")
                    if not key.startswith("xl/worksheets/") or key not in names:
                        self.warn(f"Missing or unsupported sheet {sheet.get('name')}")
                        continue
                    for i, row in enumerate(xml(key).iterfind(".//{*}row"), 1):
                        cells = []
                        for c in row.findall("{*}c"):
                            value = c.findtext("{*}v") or ""
                            if c.get("t") == "s":
                                value = shared[int(value)]
                            if c.get("t") == "inlineStr":
                                value = val(c)
                            formula = c.findtext("{*}f")
                            if formula:
                                value = f"={formula} [cached: {value}]"
                            if value:
                                cells.append(f"{c.get('r','?')}={value}")
                        self.add(f"{sheet.get('name')}!row {row.get('r',i)}", "\t".join(cells))
            elif "ppt/presentation.xml" in names:
                self.kind = "pptx"
                for n in sorted(k for k in names if re.fullmatch(r"ppt/(slides/slide|notesSlides/notesSlide)\d+\.xml", k)):
                    self.add(n, "\n".join(val(p) for p in xml(n).iterfind(".//{*}p")))
            else:
                self.warn("ZIP not unpacked; only OOXML text is supported")
                return
            if "docProps/core.xml" in names:
                for item in xml("docProps/core.xml"):
                    k = item.tag.split("}")[-1]
                    self.field("office_" + k, item.text, "docProps/core.xml#" + k)


class Html(HTMLParser):
    def __init__(self, reader):
        super().__init__()
        self.reader = reader
        self.hidden, self.pending, self.line = 0, [], 1

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script", "template"):
            self.hidden += 1
        if tag in ("p", "br", "div", "td", "li", "h1", "h2", "h3", "tr", "title"):
            self.flush()
        if tag == "meta" and not self.hidden:
            a = dict(attrs)
            k = (a.get("name") or "").lower()
            if k.startswith("citation_") and k[9:] in LABELS:
                self.reader.field(LABELS[k[9:]], a.get("content"), f"meta {k} L{self.getpos()[0]}")

    def handle_endtag(self, tag):
        if tag in ("style", "script", "template"):
            self.hidden = max(0, self.hidden - 1)
        if tag in ("p", "div", "title", "h1", "h2", "h3", "li", "td", "tr"):
            if tag == "title":
                self.reader.field("html_title", "".join(self.pending), f"title L{self.line}")
            self.flush()

    def handle_data(self, data):
        if not self.hidden:
            if not self.pending:
                self.line = self.getpos()[0]
            self.pending.append(data)

    def flush(self):
        self.reader.add(f"HTML L{self.line}-L{self.getpos()[0]}", "".join(self.pending))
        self.pending = []


def extract(path: Path, name: str) -> dict:
    """Inspect one readable regular file. 'name' is a hint, never opened."""
    r = Reader()
    path, ext = Path(path), Path(name).suffix.lower()
    try:
        if path.is_symlink() or not path.is_file():
            raise Limit("Non-regular file or symlink")
        with path.open("rb") as f:
            head = f.read(4096)
            if not head:
                r.kind = "empty"
            elif b"%PDF-" in head[:36]:
                r.pdf(path)
            elif head.startswith(b"PK\x03\x04"):
                r.office(path)
            elif head.startswith((b"\xff\xfe", b"\xfe\xff", codecs.BOM_UTF32_BE)) or b"\0" not in head:
                if path.stat().st_size > MAX_SOURCE:
                    raise Limit("Source exceeds 16 MiB text parsing limit; index selected ranges separately")
                f.seek(0)
                buf = f.read(MAX_SOURCE + 1)
                if buf.startswith((codecs.BOM_UTF32_BE, codecs.BOM_UTF32_LE)):
                    text = buf.decode("utf-32")
                elif buf.startswith((codecs.BOM_UTF16_BE, codecs.BOM_UTF16_LE)):
                    text = buf.decode("utf-16")
                else:
                    try:
                        text = buf.decode("utf-8-sig")
                    except UnicodeDecodeError:
                        text = buf.decode("gb18030")
                        r.warn("Encoding inferred as GB18030; verify text")
                if any(ord(c) < 32 and c not in "\t\n\r\f" for c in text[:4096]):
                    raise Limit("Unexpected control characters; verify format")
                r.structured(text, ext)
            else:
                r.kind = "binary"
                r.warn("Unsupported binary, encoding or damaged header")
        if ext in (".pdf", ".xlsx", ".docx", ".pptx") and r.kind != ext[1:]:
            r.warn(f"Extension {ext} inconsistent with detected {r.kind}")
    except Limit as e:
        r.warn(str(e))
    except Exception as e:
        r.warn(f"Extraction incomplete ({type(e).__name__}); check format and access")
    if not r.chunks:
        r.warn("No searchable text extracted")
    if r.dois:
        pairs = [(k, v) for k, v in r.dois.items() if k != r.fields.get("doi", {}).get("value")]
        if pairs:
            r.fields["doi_candidates"] = {"value": [k for k, v in pairs], "source": " | ".join(v for k, v in pairs)}
    return {"kind": r.kind, "chunks": r.chunks, "fields": r.fields, "warnings": r.warnings}


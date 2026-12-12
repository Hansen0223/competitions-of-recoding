# 运行手册　research-vault 1.0

## 环境与最短调用

整个目录放在 Agent 的 Skill 路径。平台安装在 `/skills/weekly-skill`。以下从 Skill 根目录运行。核心为 Python 3.10+ 标准库与 SQLite，源码均在 scripts。无网络依赖。PDF 文字层可用环境自带的 PyMuPDF（`fitz`）或 Poppler 的 `pdftotext`，标准 JSON Schema 细查可用 `jsonschema`。自有环境缺少且允许安装时可在虚拟环境运行 `python -m pip install pymupdf jsonschema`，遵守各包许可；受限环境直接用已有工具。示例不需安装任何包。

**可复跑示例，全部材料为合成数据。** 在一个不存在的工作目录运行：

```sh
python -B scripts/demo.py demo-work
python -B scripts/search.py query demo-work/library "午间观测 K17"
python -B scripts/vault.py verify demo-work/library --source demo-work/inbox
```

输入由 demo.py 生成。例如 A/记录.txt 有 “Sample K17, reading 18.3 at noon.”，B/记录.txt 读数为 18.8，副本/另存.txt 与 A 相同。交接表给出项目 P8。程序执行入库、别名定位、模拟损坏其**新建示例库**的索引、重建、比对、恢复及打包。示例输出节选为 `{"inputs":9,"preserved_contents":7,"identical_after_restore":9}`。检查 demo-work 下的 plan.json、comparison.json、hits.json、repair.json、restore.json、verify.json 及 library.zip。复跑示例用新目录。

## 有规则的入库

`python -B scripts/vault.py ingest inbox library --plan plan.json`。源目录、库、恢复目录互不嵌套。路径按输入根目录精确相对定位，分隔符为 /，区分大小写。无计划也能先盘点、提取、按类型归档和索引。以下为示意配置，按实际资料删改。

```json
{
  "case_id": "demo-only",
  "template": "{project}/{year}/{kind}/{name}",
  "files": {
    "A/记录.txt": {
      "id": "a", "role": "observation", "group": "obs", "version": "v1",
      "meta": {"year": "2025"}, "evidence": {"year":"A/记录.txt L2"}
    },
    "B/记录.txt": {
      "id": "b", "group": "obs", "version": "v2", "parent": "a",
      "relation": "content_revision", "evidence": {"parent": "记录/版本.md L1"},
      "target": "P8/2025/current/记录.txt"
    },
    "副本/另存.txt": {"id":"copy","aliases":["午间观测"],"evidence":{"aliases":"记录/版本.md L2"}},
    "交接表.csv": {"role":"ledger"},
    "记录/版本.md": {"role":"admin"}
  },
  "events": [{"id":"a","change":"待核 → 已核","evidence":"记录/版本.md L3"}],
  "field_map": [{"table":"交接表.csv","key":"path","columns":{"project":"project"}}]
}
```

- `id` 为唯一文件标识，默认取相对路径 SHA-256 的前 16 位加前缀。多文件对应一个工作用 group，保留文献 ID、源系统记录 ID 和文件 ID 的对应表。aliases 为字符串数组。role 可填正文、附件、数据、说明等实际角色。填可选 sha256 会先对照期望哈希，不符不入库。
- `meta` 是已核定的任意字段，如项目、年份、仪器、责任人、许可证、保留期或授权范围。每个字段在 evidence 中给文件与页/行/记录位置。来源不足的值进入 unverified。程序不判断来源的语义真伪。自动解析的 extracted 保持独立，其 value、source 给出候选及出处。PDF/Office 内嵌属性不自动等于论文作者和发表时间。引用中的 DOI 也可能属于其他论文。
- `field_map` 支持 CSV 的完整相对路径键，columns 为源列名到目标字段名，encoding 默认 utf-8-sig，可指定 delimiter。表头算记录 1，多行单元格按逻辑记录计。首个值保留，冲突入 issues，须人工按工单裁决。只具记录 ID 的表先做显式 ID 对照并检查一对多。把原始表位置写入 evidence。
- `parent` 指向上游文件 ID，必须配 evidence.parent。relation 写实际关系，note 说明差异。管理事件在 events 逐项保留 ID、时间、来源、前后值和 evidence。程序检查缺父项、环和部分矛盾，输出前 400 行提取文本的差异节选（上限 2500 字符）。空差异不能证明文件相同。
- 默认 `files/{role}/{kind}/{name}`。template 使用 meta 的简单字段或 id、role、kind、group、version、name、stem、sha12，缺值写 unknown。需要精确路径就设置 files 下相对的 target。规范化 NFC，替换不兼容字符，长名缩短并带摘要。不同内容同目标时追加 ~哈希前缀。相同字节默认共享首个位置，指定不同 target 可保留物理副本。需要原样交付外部目录结构时，再按工单用 restore 或 reconcile 输出到空目录并复核。

## 输出与核查

| 文件 | 用途 |
|---|---|
| inventory.jsonl | 原始文件与目录、空目录、链接和异常。mode 和 readable 反映本机观测，mtime_ns 是时间戳，不能推断共享许可。 |
| manifest.jsonl | 一条实际文件或异常一行。source、size、sha256、stored、duplicate_of、action、status、warnings 关联字节、来源、结果与异常。 |
| relations.json、issues.json | 精确副本、同名异文、歧义别名、工作组、版本边、管理事件，以及需核实的异常和缺件。 |
| segments.jsonl、index.sqlite | 单份内容的定位文本和可重建索引。locator 对应原文件的页、行、段、表格或 JSON 路径，长段按字符再分块。 |
| state.json、operations.jsonl、summary.json、checksums.json | 输入与规则指纹、UTC 操作流水、计数、快照校验表。对外传递时另存归档哈希作为独立核对值。 |

验证 `python -B scripts/vault.py verify library --source inbox`。另用 `python -B scripts/search.py check library` 校验 SQLite、逻辑记录和源台账指纹。缺索引或损坏时先核对两份 JSONL 的哈希，运行 `python -B scripts/search.py build library`，再验证、重查。query 或 batch 可加 `--limit 10 --out hits.json`，只写新 JSON。检索按 NFKC 和大小写归一、中文双字和字母数字词找候选，再核对原文。span 是定位段内引文的零起始、右端不含区间。区分 text、meta、extracted、aliases 等证据种类。长短语跨段或同义表达可能漏检，须拆词和复读。

## 恢复与打包

```sh
python -B scripts/vault.py restore library restored --report restore.json
python -B scripts/vault.py restore library subset --id a --as current/a.txt --report selected.json
python -B scripts/reconcile.py library expected.json recovered repair.json
python -B scripts/vault.py pack library library.zip --report pack.json
```

- restore 按原始文件相对路径还原物理副本，单个 --id 可用 --as 改目的名。恢复内容不恢复原 ACL、时间、空目录或链接。对照原件在新目录复原，回滚时切回原库，不就地覆盖。
- expected.json 是数组，例如 `[{"path":"遗失/午间观测.txt","from_id":"a","evidence":"交接清单第 3 行明确指定 a"}]`。优先用权威清单的 sha256；有明确证据时允许 from_id，两者都有必须相符。无可信对应就保留 possible_ids 待核实。repair.json 保存原路径状况、所用记录、等值副本和回读哈希。源 ID 单独成立时只能证明复制一致，不能证明等于遗失原件。目标冲突不覆盖。
- pack 从校验表生成 ZIP，读回检查成员和每个 SHA-256。外部问答、映射与恢复报告另交。归档前核查数据范围，索引和节选也含原文，遵守与原始材料相同的访问限制。程序不加密、不代办云端上传或变更访问权。

## 限制和故障处置

入库和恢复命令返回 0 完成、2 部分、1 出错。相同规则和输入重跑已完成快照时回读核验。未完成的同指纹目录可复用一致副本，单文件从头重拷。若权限、空间、输入或参数变化，保留旧日志，解决后新建快照。校验表用于发现意外损坏，不能代替独立签名。仅处理可信、独占的本地工作目录，不支持并发写、特殊设备或跟随链接。

文本源解析上限 16 MiB，PDF 256 MiB、500 页。每个内容最多约 2097152 字符、12000 段，每段通常不超 1200 字符。超限仍流式哈希和复制，检查 warnings。OOXML 只读文字和缓存，公式不重算；一般压缩包不展开，扫描页不自动 OCR。批量较大时按项目分批，跨批按完整摘要再对账。未读文件、字段无法判断、提取失败须分开标注；恢复后重新核验所有工单项。

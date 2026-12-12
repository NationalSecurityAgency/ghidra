#!/usr/bin/env python3
"""One-off migration: split docs/programdb/decision-log.md into DA-range
shards plus an index stub (decision-log.md keeps its path).

Rules (agreed 2026-12-13, option B):
- DA numbers are never renumbered; entry title lines are kept verbatim.
- Entries are sorted ascending by DA number (pending entries keep their
  neighbourhood via fractional keys).
- DA139 duplicated at top/bottom is byte-identical: top copy dropped.
- DA138 duplicated: bottom (full) copy kept; the top copy's unique
  "> **状态订正（DA139...）**" blockquote is appended to the kept copy.
- Entry bodies are otherwise verbatim, except historical
  ``decision-log.md:<line>`` self-references are rewritten to DA-number
  references (counted and listed in the index stub).
- Trailing ``---`` separators between entries are normalised.
- Shards live next to the index (same directory) so bare relative paths
  in entry bodies (evidence/, design/, tools/) keep resolving.
- DA153 is reserved (DA65 drift correction, see
  tools/run-l1-btree-g6.ps1) and is NOT assigned to pending entries.

Writes: decision-log-da025-063-*.md, decision-log-da064-091-*.md,
decision-log-da092-119-*.md, decision-log-da120-152-*.md and the
rewritten decision-log.md index stub. Aborts if a shard already exists.
"""
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "docs" / "programdb" / "decision-log.md"

SHARDS = [
    (25, 63, "decision-log-da025-063-l0-l1.md", "DA25–DA63（L0/L1 地基）"),
    (64, 91, "decision-log-da064-091-l2-definition.md", "DA64–DA91（L2 定义与 LS 立项）"),
    (92, 119, "decision-log-da092-119-code-merge.md", "DA92–DA119（code 合入与 M3）"),
    (120, 10**9, "decision-log-da120-152-slices.md", "DA120–DA152（LS 各片推进）"),
]

ENTRY_RE = re.compile(r"^##\s+(DA\d+)\b")
PENDING_RE = re.compile(r"^##\s+`?DA-待定")
FULL_REF_RE = re.compile(r"decision-log\.md:(\d+)(?:-(\d+))?")
BARE_REF_RE = re.compile(r"`\:(\d{3,4})`")

# Curated index remarks (only where the entry body itself says so).
REMARKS = {
    32: "部分被 DA50 推翻（见 DA50 标题）",
    45: "架构结论被 DA62 撤销（实测事实保留）",
    63: "部分被 DA64（L2 行）/ DA65（门禁行）取代，作废清单见 DA66",
    87: "被 DA89 更正结论、DA96 自我更正（原文保留）",
    138: "「未做」清单其后由 DA139 落地（状态订正段已合并入本条）",
}
NESTED = [
    (75, 74, "M3 的基线：内存表早就在内核里（2026-12-07）", "DA74 内 ### 子节"),
    (76, 74, "行级 trace 的位置、形状与第一份结果（2026-12-07）", "DA74 内 ### 子节"),
    (77, 74, "记录级差分通过 + 门禁脚本的假绿来源（2026-12-07）", "DA74 内 ### 子节"),
    (83, 82, "无 JVM 可读证据工具化（`dbdump --verify`，2026-12-08）", "DA82 内 ### 子节"),
    (99, 100, "`LS-4` `M1`：只读字节键的范围裁定与契约登记（2026-12-09）", "DA100 内 ### 子节"),
]


def pending_label(title_line: str) -> str:
    if "收口验收" in title_line:
        return "DA-待定（LS-4 M1 收口验收）"
    if "计数器快路径" in title_line:
        return "DA-待定（计数器快路径）"
    if "DA-待定-ls2b" in title_line:
        return "DA-待定-ls2b"
    return "DA-待定"


def clean(lines):
    out = list(lines)
    while out and out[-1].strip() in ("", "---"):
        out.pop()
    return "\n".join(out)


def shard_for(key):
    for lo, hi, fname, label in SHARDS:
        if lo <= key <= hi:
            return fname, label
    raise AssertionError(f"no shard for key {key}")


def main():
    for _, _, fname, _ in SHARDS:
        if (SRC.parent / fname).exists():
            sys.exit(f"abort: shard already exists: {fname}")

    lines = SRC.read_text(encoding="utf-8").splitlines()
    starts = [i for i, l in enumerate(lines) if ENTRY_RE.match(l) or PENDING_RE.match(l)]
    assert starts, "no entries found"
    preamble = lines[: starts[0]]

    raw_entries = []
    for pos, s in enumerate(starts):
        e = starts[pos + 1] if pos + 1 < len(starts) else len(lines)
        m = ENTRY_RE.match(lines[s])
        num = int(m.group(1)[2:]) if m else None
        raw_entries.append(
            {
                "start": s + 1,  # 1-based, for old-line mapping
                "end": e,  # exclusive, 0-based index of next entry
                "num": num,
                "title_line": lines[s],
                "text": clean(lines[s:e]),
            }
        )

    # old line number -> label (for rewriting historical line references)
    line_label = {}
    for ent in raw_entries:
        label = f"DA{ent['num']}" if ent["num"] is not None else pending_label(ent["title_line"])
        for ln in range(ent["start"], ent["end"] + 1):
            line_label[ln] = label

    # --- dedupe: keep last occurrence for DA138/DA139 ---
    by_num = {}
    dropped = []
    for ent in raw_entries:
        if ent["num"] is None:
            continue
        if ent["num"] in by_num:
            dropped.append(by_num[ent["num"]])
        by_num[ent["num"]] = ent
    assert sorted(d["num"] for d in dropped) == [138, 139], dropped

    kept138 = by_num[138]
    top139 = next(d for d in dropped if d["num"] == 139)
    bot139 = by_num[139]
    assert top139["text"] == bot139["text"], "DA139 copies differ; aborting"

    top138 = next(d for d in dropped if d["num"] == 138)
    note_lines = []
    collecting = False
    for l in top138["text"].split("\n"):
        if l.startswith("> **状态订正"):
            collecting = True
        if collecting and l.startswith(">"):
            note_lines.append(l)
    assert note_lines, "DA138 top copy has no status-correction blockquote"
    kept138 = dict(kept138)
    kept138["text"] = kept138["text"] + "\n\n" + "\n".join(note_lines)

    entries = []
    last_num = 0
    pending_seq = 0
    for ent in raw_entries:
        if ent["num"] is not None:
            if by_num[ent["num"]] is not ent and not (
                ent["num"] == 138 and ent is kept138
            ):
                continue
            if ent["num"] == 138:
                ent = kept138
            key = float(ent["num"])
            last_num = ent["num"]
            pending_seq = 0
        else:
            pending_seq += 1
            key = last_num + 0.5 + pending_seq * 0.01
        entries.append({**ent, "key": key})

    # --- rewrite historical line references inside entry bodies ---
    stats = Counter()

    def repl_full(m):
        n = int(m.group(1))
        label = line_label.get(n, "原档案")
        stats["full"] += 1
        rng = f"-{m.group(2)}" if m.group(2) else ""
        return f"{label}（旧 decision-log.md:{n}{rng}）"

    def repl_bare(m):
        n = int(m.group(1))
        label = line_label.get(n, "原档案")
        stats["bare"] += 1
        return f"`{label}（旧 :{n}）`"

    for ent in entries:
        new_lines = []
        for l in ent["text"].split("\n"):
            if "decision-log" in l:
                l = FULL_REF_RE.sub(repl_full, l)
                l = BARE_REF_RE.sub(repl_bare, l)
            new_lines.append(l)
        ent["text"] = "\n".join(new_lines)

    entries.sort(key=lambda e: e["key"])

    # --- write shards ---
    shard_texts = {}
    for lo, hi, fname, label in SHARDS:
        members = [e for e in entries if lo <= e["key"] <= hi]
        nums = [e["num"] for e in members if e["num"] is not None]
        header = (
            f"# ProgramDB 决策日志分片 — {label}\n\n"
            f"> 本片由原 `decision-log.md` 于 2026-12-13 按方案 B 重构拆分（DA 号升序）；"
            f"条目正文逐字搬运，例外见索引存根的迁移说明。返回索引：[decision-log.md](decision-log.md)\n"
        )
        body = "\n\n---\n\n".join(e["text"] for e in members)
        shard_texts[fname] = header + "\n" + body + "\n"
        print(f"{fname}: entries={len(members)} DA{min(nums)}-DA{max(nums)}")

    # --- verify before touching the index: reparse shards, compare texts ---
    expect = Counter(e["text"] for e in entries)
    got = Counter()
    for fname, text in shard_texts.items():
        sl = text.splitlines()
        sidx = [i for i, l in enumerate(sl) if ENTRY_RE.match(l) or PENDING_RE.match(l)]
        for pos, s in enumerate(sidx):
            e2 = sidx[pos + 1] if pos + 1 < len(sidx) else len(sl)
            got[clean(sl[s:e2])] += 1
    assert expect == got, "shard round-trip mismatch"
    numeric = [e["num"] for e in entries if e["num"] is not None]
    assert len(numeric) == len(set(numeric)) == 122, len(numeric)
    assert sum(1 for e in entries if e["num"] is None) == 3
    print(f"round-trip OK: {len(entries)} entries (122 numbered + 3 pending)")

    for fname, text in shard_texts.items():
        (SRC.parent / fname).write_text(text, encoding="utf-8", newline="\n")

    # --- build index stub ---
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except Exception:
        head = "未知"

    def title_of(ent):
        t = ent["title_line"]
        t = re.sub(r"^##\s+", "", t)
        t = re.sub(r"^(DA\d+|`DA-待定[^`]*`|DA-待定-ls2b)\s*", "", t)
        return t.strip().lstrip("—").strip().replace("|", "\\|")

    rows = []
    for ent in entries:
        fname, _ = shard_for(ent["key"])
        stem = fname.removesuffix(".md")
        if ent["num"] is not None:
            code = f"DA{ent['num']}"
            remark = REMARKS.get(ent["num"], "")
            if ent["num"] == 139:
                remark = "文首副本与文末副本逐字相同，迁移时删除文首副本"
        else:
            code = pending_label(ent["title_line"])
            remark = "未发号（见下方说明）"
            if "ls2b" in code:
                remark = "立项条目；其 M3 收口已由 DA143 正式发号，原条目保留"
        rows.append((ent["key"], f"| {code} | {title_of(ent)} | [{stem}]({fname}) | {remark} |"))
    for num, parent, ttl, where in NESTED:
        fname, _ = shard_for(float(parent))
        stem = fname.removesuffix(".md")
        rows.append(
            (
                num + 0.5,
                f"| DA{num} | {ttl} | [{stem}]({fname}) | {where}（父条目 DA{parent}） |",
            )
        )
    rows.append(
        (98.5, "| DA98 | — | — | 无正文条目；仅编号占用登记（DA94/DA97/DA100 文内提及） |")
    )
    rows.sort(key=lambda r: r[0])
    index_table = "\n".join(r[1] for r in rows)

    shard_map = "\n".join(
        f"| {label} | [{fname}]({fname}) |" for _, _, fname, label in SHARDS
    )

    # keep the original global-numbering pointer (preamble lines 3-4), trimmed
    pointer = "\n".join(preamble[2:4])

    stub = f"""# ProgramDB 决策日志（索引）

{pointer}
> 编排（2026-12-13 重构）：本文件为索引存根，正文按 DA 号段拆在同目录四个分片中（见下表）；新条目追加到当前末分片，DA 号永不重编号。迁移前单文件版本见 git 历史（`{head}` 的 `docs/programdb/decision-log.md`）。

## 分片地图

| 号段 | 文件 |
|---|---|
{shard_map}

## 全局索引

| 编号 | 标题 | 分片 | 备注 |
|---|---|---|---|
{index_table}

## 编号空洞与预留

- **DA0–DA24**（ProgramDB 路线之外）：`DA0`–`DA10`、`DA18`–`DA21`、`DA23` 在 `docs/disassembly/decision-log.md`；`DA11`–`DA17`、`DA22`、`DA24` 散在 `docs/disassembly/review/HARDENING-REPORT.md`、`docs/disassembly/E2E-VALIDATION.md`、`docs/programdb/design/decision-input.md` 与 `docs/programdb/stage0-acceptance.md`。
- **DA75/DA76/DA77**：`DA74` 内的 `###` 子节；**DA83**：`DA82` 内的 `###` 子节；**DA99**：`DA100` 内的 `###` 子节。均未升为独立条目，引用时直接用该 DA 号。
- **DA98**：无正文条目，仅编号占用登记。
- **DA153**：已预留给「DA65 口径漂移订正」（登记见 `tools/run-l1-btree-g6.ps1` 注释），尚未落条；**不要占用**。
- **未发号条目（3 条）**：`DA-待定（LS-4 M1 收口验收）`、`DA-待定（计数器快路径）`、`DA-待定-ls2b`。因 DA153 已被预留，本次迁移不发号，原文保留在 DA92–DA119 分片的原位置；发号由 master 按既有规则另行处理。

## 新增条目规则

- 只在 master 上发号（`STAGE-INDEX.md` §6.1 规则 1）；分支内用 `DA-待定-<片>`，合入时统一发号。
- 追加到当前末分片（`decision-log-da120-152-slices.md`）；该分片超过约 1600 行时再切新分片（如 `decision-log-da153-*.md` 顺延，DA153 本身仍归 DA65 漂移订正条）。
- 标题格式不变：`## DAxxx <标题>（YYYY-MM-DD）`，以保证锚点稳定。
- 正文建议瘦身模板：背景（≤5 行）→ 决定 → 证据（只给链接，不内嵌全量数据）→ 未决项；实测长报告放 `evidence/`，条目只留结论与指针。

## 迁移说明（2026-12-13，方案 B）

- 来源：单文件 `decision-log.md`（4955 行，DA25–DA152 共 124 个 `## DA` 标题，含 2 组重复）。
- 去重：DA139 文首/文末副本逐字相同，只保留文末顺排副本；DA138 保留文末完整版，文首压缩版独有的「状态订正（DA139）」引用块已合并到保留副本末尾。除此之外，正文逐字搬运；分片间 `---` 分隔符已归一化。
- 排序：全文按 DA 号升序（原有三段逆序插段已拉平）；3 条未发号条目保留在数值邻位。
- 行号引用：条目内历史 `decision-log.md:<行号>` 自引用共改写 {stats['full'] + stats['bare']} 处（完整式 {stats['full']} 处、裸行号式 {stats['bare']} 处），改写为 DA 号引用并保留旧行号备查（形如 `DA64（旧 decision-log.md:1361）`）。历史 dated 记录中的行号引用不回改，其行号指迁移前版本（见 git 历史 `{head}`）。
- 核验：迁移脚本 `tools/refactor-decision-log-20261213.py` 在写入后逐条回读分片并与预期条目文本做多重集比对（122 条编号条目 + 3 条未发号条目，无丢失、无重复号）；脚本同时打印各分片条目数与号段范围。
- 同目录分片：分片放在与索引同一目录，正文中的裸相对路径（`evidence/`、`design/`、`tools/`）无需改写即可继续解析。
"""
    SRC.write_text(stub, encoding="utf-8", newline="\n")
    print(f"index stub written: {SRC}")
    print(f"line-ref rewrites: full={stats['full']} bare={stats['bare']}")


if __name__ == "__main__":
    main()

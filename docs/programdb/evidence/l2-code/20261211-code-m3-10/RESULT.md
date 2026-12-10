# LS-2 code-M3-10 结果（交叉打开矩阵 + 旧工程开/存/重开）

日期：2026-12-11　分支：`l2/code`（HEAD `209b510f50`，产品代码未改）　决策：DA109
计划：`docs/programdb/plans/2026-12-11-ls2-code-m3-rowcodec.md` §1.2
脚本：`docs/programdb/tools/run-code-m3-cross-open.ps1`
语料：WinHelloCPP（`GhidraDocs/GhidraClass/ExerciseFiles/WinhelloCPP`）
旧工程：`build/ls2-code-m1/projects/winhello`（M1 期 Java 产出）
「旧版 Java」：master `8458e8f31c` 的构建（`DB.jar` 无 `db/NativeCodeRowCodec`，已用 jar 清单核对）
DLL sha256：`7231f0e3d4f2181ad33786a38692675bb7cc2725656514815c33ecd6cefee9ab`

## 一、结论

`RESULT PASS`。三条腿、五个比较点全部行级相等；每条腿都同时用 COUNTERS 证明
「读/写真的走了预期后端」，而不是两侧都退到 Java 的假绿：

| 后端 | 判据 | 观测 |
|---|---|---|
| Rust（native table + row codec） | `active=true`、`javaPointReads=0`、`fallbackWarnings=0`、`rowCodecDecodes>0` | 每次读快照 `rowCodecDecodes` 6032～17314 |
| Java（同一构建，开关全关） | `active=false`、`javaPointReads>0`、`rowCodecEncodes=0`、`rowCodecDecodes=0` | 全部满足 |
| 旧版 Java（pre-M3 master） | `active=false`、`rowCodecDecodes=-1`（类不存在） | 全部满足 |

写路径证据（`CodeCrossOpenMutate` 日志）：ON 腿 `encodes=2`（EOL + PRE 两条注释行经
`gn_code_comment_encode`），旧版 Java 腿 `encodes=0`（`DBRecordCodec`）。写仍只有
`Table.putRecord → gn_table_put`，没有新增写导出。

## 二、矩阵结果（`summary.txt` 原文汇总）

| 腿 | 写入方 → 读取方 | 阶段 | 比较规模 | 结果 |
|---|---|---|---|---|
| java-built | Java → Rust | 打开 + 改 + 存 + 重开 | 69,084 行 / 16,140 行记录 | `EQUAL=true` |
| rust-built | Rust → 旧版 Java | 只读打开 | 69,083 行 / 16,139 行记录 | `EQUAL=true` |
| rust-built | 旧版 Java → Rust | 旧版 Java 存 + Rust 重开 | 69,084 行 / 16,140 行记录 | `EQUAL=true` |
| old-project | Java（M1 工程）→ Rust | 只读打开 | 67,618 行 / 4,878 行记录 | `EQUAL=true` |
| old-project | Rust → Java | Rust 存 + Java 重开 | 67,619 行 / 4,879 行记录 | `EQUAL=true` |

每个比较点的五张表行数完全一致（`SECTION TABLE` 与 `ROWS` 两段都相等）：

| 比较点 | Instructions | Data | Comments | Prototypes | ContextTable |
|---|---|---|---|---|---|
| java-built | 13,859 | 1,209 | 358 | 357 | 357 |
| rust-built（读） | 13,859 | 1,209 | 357 | 357 | 357 |
| rust-built（存后） | 13,859 | 1,209 | 358 | 357 | 357 |
| old-project（读） | 3,045 | 1,094 | 357 | 191 | 191 |
| old-project（存后） | 3,045 | 1,094 | 358 | 191 | 191 |

`Comments` 行数 +1 是 `CodeCrossOpenMutate` 在最小地址写 EOL/PRE 的确定变更；两个 token
（`M3-10-<corpus>-on` / `M3-10-<corpus>-oldjava`）在存后两侧快照中都存在。

## 三、Data 按类型名比较

`CodeRowSnapshot` 的 `LISTING` 段对每个 defined data 写
`LDATA <addr>/<len>/<DataType.getName()>/...`，例如
`LDATA 00400000/128/IMAGE_DOS_HEADER/true ...`、`LDATA 004000e8/248/IMAGE_NT_HEADERS32/true ...`。
交叉打开比较逐行比对这些类型名（不是只比 `Data Type ID`），表行段仍保留
`ROW Data <key> Data Type ID=<id>` 作为逐字节列值。两段都相等才算 PASS。

## 四、判据与防假绿

1. 行快照逐行比较（`compare-code-rows.ps1`）：`EQUAL=true`、`OFF_LINES=ON_LINES`、
   `OFF_ROW_LINES=ON_ROW_LINES`，并逐表核对行数。
2. COUNTERS 是判据的一部分：Rust 腿必须 `active=true` 且 `rowCodecDecodes>0`；
   Java 腿必须 `rowCodecEncodes=Decodes=0`；旧版 Java 腿必须 `rowCodecDecodes=-1`。
   `CodeRowSnapshot` 为此新增 `rowCodecDecodes`/`rowCodecEncodes` 两个探针字段（只加，不改旧字段）。
3. 写入证据：ON 腿 `M3_CROSS_MUTATE ... encodes=2`，旧版 Java 腿 `encodes=0`；
   若 row codec 开关未生效，`CodeCrossOpenMutate` 会在断言处直接失败。
4. `-readOnly` 只用于快照；改+存腿由 `CodeCrossOpenMutate` 显式 `startTransaction/endTransaction`、
   `end(true)` 后 `currentProgram.save`，不依赖 headless 的隐式保存。

## 五、复现

```powershell
# 全矩阵（构建 :DB:jar + :SoftwareModeling:jar，含本批 DLL）
& .\docs\programdb\tools\run-code-m3-cross-open.ps1
# 快速复跑（不构建、可跳过旧版 Java 腿）
& .\docs\programdb\tools\run-code-m3-cross-open.ps1 -SkipBuild -SkipOldJava
```

产物：`summary.txt`（本目录）、`build.txt`；逐次 headless 日志与 `.rows.txt` 在
`build/ls2-code-m3-10/`（`.log` 被全局 gitignore，故不入库）。

## 六、范围声明（不宣称 M3 / code 片完成）

M3-10 是验收证据，不是内核能力。M3-5（地址键）、M3-6（三路归并）、M3-7（`memoryChanged`
契约）仍无 mem 交付或计划；M3-5 另与契约 §10.1-4 冲突，待 owner 裁决（DA110）；M3-8 已由
owner 移出本片；M3-9 本片不做。在 M3-5/6/7 就绪前，code 片不能宣称完成。

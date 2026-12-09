# LS-2 `code` M1 收口验收（2026-12-07）

分支 `l2/code`。合并提交 `1be7bcc00c`（`merge(master): adopt ABI 1.1 and move the code cursor to family 0x03`）。
本目录只提交判据与摘要；422 MB 级行快照留在 `build/ls2-code-m1/snapshots/`（git 忽略）。

## 结论

- **合并**：`match master`，唯一冲突 `decision-log.md` 已按三条裁定解决。
  - ABI `0x00010001`（major=1 minor=1，来自 master）。
  - `addr_map` family `0x01`；code 游标由 `0x02` 改为 `0x03`（`0x02` 留给 master 已合入的下一个 L2 切片）。
  - 本分支原 `DA68` 改号 **DA89**，设计稿、计划、清点文档与代码注释同步。
- **M1 只读投影**：在 WinHelloCPP 与 notepad++ 两个 64 位语料上，OFF/ON 行快照逐行相等；
  9 个开关组合全部 `GATE PASS`；`:DB:test`、code 投影测试与 Rust 库测试无失败。
- **边界**：行快照是黑盒可观察结果等价，不是引擎内部等价；64 位 CPProj 未跑；错误码/多段区间/
  句柄失效仍只有单元级判据。详见「未覆盖与仅单元级判据」。

## 命令与产物

```powershell
# 合并
git -C D:\prog\github\ghidra-l2code merge --no-ff master

# Rust
cargo test --lib

# Java 单元级投影（JUnit XML 判定）
.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-code.init.gradle `
  :Base:test --tests ghidra.program.database.code.CodeProjectionEquivalenceTest `
             --tests ghidra.program.database.code.CodeProjectionRowEquivalenceTest

# DB 全量（native 开关全开 + requireNative=true）
.\gradlew.bat --offline --console=plain `
  -I docs/programdb/tools/native-code.init.gradle :DB:test

# 静态检查
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/verify-code-m1.ps1

# 行快照 + 开关组合（隔离发行版，避免与主仓并发构建互相覆盖）
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/run-code-m1-snapshots.ps1 `
  -Corpora WinHello -Combos -DistRoot build/ls2-code-m1/dist/ghidra_12.3_DEV `
  -SummaryDir docs/programdb/evidence/l2-code/20261207-m1-closeout
powershell -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/run-code-m1-snapshots.ps1 `
  -Corpora Notepad -ReuseProject -DistRoot build/ls2-code-m1/dist/ghidra_12.3_DEV `
  -SummaryDir docs/programdb/evidence/l2-code/20261207-m1-closeout
```

## 行快照差分门禁

判据脚本 `docs/programdb/tools/compare-code-rows.ps1`。失败输出必含
`table=`、`key=`、`column=`、`charOffset=`，并以退出码 1 结束；成功输出 `GATE PASS`。

**门禁自检（红）**：`gate-red.txt`。把 WinHello OFF 快照的一条 `Data` 行改成
`Data Type ID=999999`，门禁输出：

```
FAIL table=Data key=2305843009213700368 column=Data Type ID charOffset=42
GATE FAIL winhello-red
exit 1
```

**notepad++（`x86:LE:64:default`，全分析；项目复用 Task 11 的导入，快照在合并后重跑）**

| 项 | OFF | ON |
|---|---:|---:|
| 行数（`ROWS`+`LISTING`） | 5,066,251 | 5,066,251 |
| `Instructions` 行 | 363,996 | 363,996 |
| `Data` 行 | 66,895 | 66,895 |
| `Comments` 行 | 8,348 | 8,348 |
| `Prototypes` 行 | 2,238 | 2,238 |
| `ContextTable` 行 | 2,238 | 2,238 |
| `LISTING` 行 | 4,622,518 | 4,622,518 |
| `active` | false | true |
| `fallbackWarnings` | 0 | 0 |
| native 点查 | 0 | 27,195,655 |
| 迭代批次 / 行 | 0 / 0 | 3,372 / 861,782 |
| Java 点查 / 迭代读数 | 27,186,919 / 4 | 0 / 0 |
| 未迁移 Lengths / Merge / History | 33,390 / 0 / 0 | 33,317 / 0 / 0 |

**WinHelloCPP（64 位，合并后重新导入并分析）**

| 项 | OFF | ON |
|---|---:|---:|
| 行数（`ROWS`+`LISTING`） | 67,618 | 67,618 |
| `Instructions` / `Data` 行 | 3,045 / 1,094 | 3,045 / 1,094 |
| `Comments` / `Prototypes` / `ContextTable` 行 | 357 / 191 / 191 | 357 / 191 / 191 |
| `LISTING` 行 | 62,722 | 62,722 |
| `active` | false | true |
| `fallbackWarnings` | 0 | 0 |
| native 点查 | 0 | 395,564 |
| 迭代批次 / 行 | 0 / 0 | 35 / 8,278 |
| Java 点查 / 迭代读数 | 387,911 / 4 | 0 / 0 |
| 未迁移 Lengths / Merge / History | 535 / 0 / 0 | 459 / 0 / 0 |

## 开关差分组合（WinHello，`code=true` 时 3 个表前提开关的 2³）

| combo (bmgr/managed/table) | code | 期望 | 结果 | ON 计数 |
|---|---|---|---|---|
| 000 | true | Fallback | GATE PASS | active=false, fallback=1, Java 点查>0 |
| 001 | true | Fallback | GATE PASS | active=false, fallback=1, Java 点查>0 |
| 010 | true | Fallback | GATE PASS | active=false, fallback=1, Java 点查>0 |
| 011 | true | Fallback | GATE PASS | active=false, fallback=1, Java 点查>0 |
| 100 | true | Fallback | GATE PASS | active=false, fallback=1, Java 点查>0 |
| 101 | true | Fallback | GATE PASS | active=false, fallback=1, Java 点查>0 |
| 110 | true | Fallback | GATE PASS | active=false, fallback=1, Java 点查>0 |
| 111 | true | Native | GATE PASS | active=true, fallback=0, native 点查 395,783（与配对运行的 395,564 为同量级，行/批次一致） |
| 111 | false | Java | GATE PASS | active=false, fallback=0, native/code 计数=0 |

全部组合行与 OFF 基线逐行相等。完整输出见 `snapshots-summary-winhello.txt`。

## JUnit / 测试判定

按 XML 四元组（tests/failures/errors/skipped），不使用 `ignoreFailures` 的口头结论。

| 套件 | tests | failures | errors | skipped | 证据 |
|---|---:|---:|---:|---:|---|
| `:DB:test` 全量（native 开关全开） | 516 | 0 | 0 | 19 | `junit-db.txt` |
| `:DB:test` 全量（默认/Java 基线） | 506 | 0 | 0 | 47 | 本次会话记录 |
| code 投影 2 类 | 9 | 0 | 0 | 0 | `junit-code.txt` |
| `cargo test --lib` | 490 | 0 | 0 | 0 | `cargo-test.txt` |
| `verify-code-m1.ps1` | 6 项 | 0 | — | — | `verify-code-m1.txt` |

## 四条边角检查结论

### 1. `getKey()` / `rebuild()` / `recordCount` 的保证方

- 当前由 **Java `Table` 门面**保证：`getKey()` = `tableRecord.getMaxKey()+1`
  （`Table.java:838`）；`rebuild()` 扫描本表 `iterator()` 后写回 `recordCount` 与
  `maxKey`（`Table.java:542-571`）；`recordCount` 是 `Table` 字段，
  native 写在 `putNativeRecord()` 里按 `PutResult.inserted` 增减（`Table.java:1348-1355`）。
- 换掉 `Table` 后，新表必须自己提供三件事：键分配策略（maxKey 的持久化与空表 0）、
  重建时的全表扫描与 maxKey/计数写回、记录计数的持久化语义。**不能靠 Java 侧巧合成立。**
- 现有 `rebuild()` 的 maxKey 比较是 `maxKey.compareTo(rec.getKeyField()) > 0`
  （`Table.java:553`），按 `LongField.compareTo` 语义保存的是较小键；这是上游既有逻辑，
  M1 未改动。新表实现应把该判据一并纳入自己的重建契约并确认方向，不要沿用未验证的旧比较。
- **M1 只读投影不依赖这三者**：适配器只用 `AddressMap` 给出的 key 区间与五表行游标，
  不调用 `getKey/rebuild/recordCount`；快照统计也不读 `recordCount`。依赖面仅限
  「key 区间计划」与「行迭代顺序」。

### 2. 差分判据挂在哪一层

- `TraceSink` 挂在 `db/Table.java`（put/delete/getKey/rebuild）与 `DBHandle` 事务边界，
  是**记录级 Java 门面事件**。
- 本次 OFF/ON 行快照抓在**消费者层**：`CodeManager`/`NativeCodeAdapter` 之上的公开
  只读结果 + `CodeRowSnapshot` 直接遍历五表。它证明「可观察行与顺序等价」，
  **不能证明引擎内部等价**；若 `Table` 被引擎替换，`TraceSink` 抓到的是适配器事件。
- 结论：M1 的差分判据有效边界是「行/列表可观察等价」。引擎内部等价需要引擎侧 trace
  或引擎内部 JUnit，登记为 M3/引擎前置，不在 M1 声明。

### 3. 两套白名单

- 当前唯一裁决点是 `NativeTableStorage.tryOpen()` → `isWhitelisted(Schema)` →
  `DBRecordCodec.isSupported(schema)`（`NativeTableStorage.java:484,548-553`）。
- code 五表（`Instructions`/`Data`/`Comments`/`Prototypes`/`ContextTable`）均为长键表，
  走同一 `Schema` 判据；`NativeCodeAdapter.bind()` 不再做第二次表资格判断，只要求
  `nativeProjectionHandle()!=0`，因此不会出现「一真一假」。
- 若新栈自带 schema/键类型判断，必须收敛到上述唯一裁决点（由 `isWhitelisted` 调用新栈
  的资格函数，或新栈直接实现该函数），**不得在 code 层再长一套**。code 的失败语义仍是
  整特性回退（任一行 0 → `bind` 返回 null，`fallbackWarnings++`）。

### 4. 单开关回退与三开关差分

- `ghidra.db.nativeCode.enabled` 默认 `false`；`NativeCodeView.isRequested()` 只读这一个
  属性（`NativeCodeView.java:197-199`），`CodeManager` 在开关关闭时根本不创建适配器
  （`CodeManager.java:118-127`），因此 **`gn_code_*` 调用为零**。
- 组合 `111 + code=false`（表栈全 native、只关 code）实测：行相等、`active=false`、
  `fallbackWarnings=0`、code 计数全 0。注意：此时 `gn_table_*`/`gn_bmgr_*` 仍为 native，
  「零 native 调用」仅指 code 投影，不是整栈。
- 三开关差分覆盖：上表 8 个 2³ 组合 + 1 个「表全开、code 关」组合；`fallbackWarnings=1`
  且 Java 读数为正的 7 个组合证明任一表前提关闭都会整特性回退，不会逐记录混用。

## 五、`TableFactory` / `SqlTableFactory` / `InternalClassTableFactory` 归属

在本仓、主仓 `D:\prog\github\ghidra` 及全部本地分支中均**不存在**这三个类
（`git grep` 与文件系统搜索均为空）。因此在本分支无法给出生产/测试/待删归属；
若它们属于新引擎栈的另一分支或未提交目录，请给出路径后按「仅测试使用则移入 test 源集，
生产使用则补调用点与构建配置，无引用则删除」判定。

## 未覆盖与仅单元级判据

- **CPProj（64 位第二语料）未跑**：Task 11 即为范围裁剪，本次未补；M1 的第二个大语料
  端到端证据仍缺。
- **错误码与游标边界仅单元级**：`-9` 缓冲不足、`-1` 坏体、`-100` 跨族/陈旧句柄、
  多段 key 区间、`resetNativeStorage` 后失效，均由 `ffi_code.rs` 单元测试覆盖，
  没有 headless 端到端注入。
- **未迁移路径仍有 Java 读**：`Property Map - Lengths`、`CommentHistory`、三路归并
  （`getCodeUnitBefore/After`）；计数见上表，ON 期不为 0 属预期。
- **写路径/undo/redo/事件**不在 M1；快照为 `-readOnly`。
- **行快照是黑盒可观察等价**，不覆盖引擎内部结构、页布局、缓存命中顺序。
- **notepad 项目复用 Task 11 导入**（Java 模式）；WinHello 为合并后全新导入。
- 运行环境为 **2026-11-26 发行版布局 + 合并后的 DB/SoftwareModeling/DLL**，不是主仓
  dev 布局；主仓当时有并发 Gradle 任务，隔离运行避免互相覆盖。**同一 DLL 的多个路径
  副本会被 Windows 视为不同模块，句柄不互通**；harness 固定为单一路径。

## 新栈前置（登记，不在 M1 硬做）

1. **表语义契约**：新表实现必须自己保证 `getKey()` 的键分配、`rebuild()` 的全表扫描与
   maxKey/`recordCount` 写回、记录计数持久化；不得依赖 Java `Table` 门面的现有实现。
   `Table.rebuild()` 的 maxKey 比较方向已按 **DA91 只登记不修**：现状是保存较小键，依赖
   rebuild 修复 maxKey 的场景可能分配出已占用的键；`isConsistent()` 不校验 maxKey。
   新栈动该路径前必须先写失败用例（`maxKey` 偏低 → rebuild → 断言真实最大值），红后再改。
2. **引擎侧判据**：若 M3 需要证明引擎内部等价，必须由引擎侧 trace 或引擎内部 JUnit 提供；
   `Table` 级 `TraceSink` 与本次行快照都只到适配器/可观察结果层。
3. **唯一白名单裁决点**：新栈的 schema/键类型资格判断应收敛到
   `NativeTableStorage.isWhitelisted`，code 层不得再生一套。
4. **`TableFactory` 三文件**：已按 **DA90** 做只读全机/全分支搜索（13 个 worktree、17 个本地
   分支，文件名与引用都查了），**本机与本仓全部分支均无，待提供路径**；不按命名猜归属。

> 上述两条（DA90/DA91）写入 `docs/programdb/decision-log.md`，均为收尾裁定，不改产品代码。

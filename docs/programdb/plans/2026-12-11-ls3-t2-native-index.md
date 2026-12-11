# LS-3 T2 原生索引执行计划（DA129 立项）

**日期**：2026-12-11　**分支**：`ls3/t2-native-index`（独立 worktree，自 master `0e84acc1f8` 起）
**依据**：`design/l2-slice-symbol-design.md` §4（M3 债务收口）/§9.2/§9.10/§9.11、DA111（三笔 T2 前置）、DA82（M1/M2 等价证据）
**定位**：LS-3 的 M3 已按债务记账收口（DA111）；本计划是 DA111 登记的三笔 T2 前置中
「原生索引」的执行序列，终点是符号查询（至少固定宽索引面）可脱离 Java 索引表，
写入仍全程经 `db.Table` 唯一路径（与 code 片 DA119 同口径，不造第二写路径）。

## 0. 前置认定（DA129）

| 前置 | 认定 | 依据 |
|---|---|---|
| C2-b 记录号计数器 | **视为满足** | 记录号分配留 Java（`Table.getKey()`，与 code DA120 同一裁定先例）；写代次计数已下沉（DA114 `gn_table_mod_count`/`view_epoch`）；主表计数账目由既有原生写路径同一笔维护（DA82 写后读回证据） |
| UC-C5 复合键 | **读侧已备、写侧待做** | LS-4 已交付裸键迭代读（`gn_table_raw_iter_*`，46 张索引背衬表 reader=ok）；字段键表的通用打开/写维护未做（`gn_table_open` 对字段键表无 codec，行体只经 raw iter） |
| 原生索引 | 本计划主体 | 见 §1–§4 |

## 1. 分期与门禁

### Phase 1：点查原生化（固定宽）— 本批已完成

- `FieldIndexTable.findPrimaryKeys` 固定长路线：单值字节区间
  `[value+minPk, value+maxPk]`（`NativeIndexFieldIterator.bounds` 已有翻译）
  + `NativeRawKeyCursor` 直读，逐行解码 `IndexField` 取主键。
  不复用扫描迭代器（它按值去重，点查要全部主键）。
- 拒绝面显式计数回退 Java 整查：变长（0x34）、截断值、内核不可用。
- 门禁：`NativeIndexRowStreamTest` 点查等价 3 例（同值多行、负值、变长计数回退）+
  全 `db` 索引相关套件回归。覆盖面：Symbols 按地址/按命名空间的固定宽索引点查
  （§9.10 计数：`getPrimarySymbol` 39.4 万次、`getSymbols(Namespace)` 19.8 万次量级）。

### Phase 2：变长索引点查与迭代补全

- 目标：`getSymbols(String)`（0x34，§9.10 计数 1.5 万次量级）与
  `indexIterator(startField)` / 反向起点形态。
- 内核缺口：变长键前缀界（raw iter 已按字节界扫描，缺的是 Java 侧
  `IndexField` 变长编码的前缀界翻译与截断复核语义对齐——点查时对候选行
  回主表复核实际字段值，Java 路径已有此逻辑，须原样保留）。
- 门禁：同 Phase 1 的等价用例扩到变长表（DBIndexedTableTest 同型夹具）+
  unsupported 计数归零（本 Phase 拒绝规则内）。

### Phase 3：维护原生化（UC-C5 写侧）

- 内核：字段键节点写路径（FieldLeaf/Interior 的插入/删除/分裂，节点字节格式
  须与 Java `FixedKeyRecordNode`/`VariableKeyRecordNode` 互读——以
  `dbdump --verify` oracle 与 Java 读回双向门禁钉住）；
  `gn_table_open` 字段键表打开语义与 `NativeTableStorage` 白名单扩展
  （`useLongKeyNodes` 谓词的替代判据）。
- Java：`FieldIndexTable.addEntry/deleteEntry` 在开关开且表已原生时路由内核，
  失败整表回退（不半维护）；开关默认关。
- 门禁：增删改后索引与主表一致性（`Table.isConsistent`）、回滚/undo 后索引可见性、
  旧库（Java 写）与新库（内核写）互读、Symbols 全分析语料摘要对拍（DA82 harness 复跑）。

### Phase 4：查询面审计、默认开关裁决、收口

- `SymbolManager` 热查询逐条对账（`getPrimarySymbol`/`getSymbols(String)`/
  `getSymbols(Namespace)`/迭代器族），拒绝计数清零或显式登记豁免。
- 开关 A/B 性能（索引占采样 CPU 4.1% 为上限收益，§9.11）：无显著劣化才翻默认，
  与 code 片 rowCodec 默认裁决同程序（打包，不单点翻）。
- 收口 DA + `STAGE-INDEX` LS-3 行更新（master 侧）。

## 2. 不变量（每期不得破坏）

1. ABI 只追加；`.gbf` 字节布局不变（双向兼容是 Phase 3 的硬门禁）。
2. 写唯一路径不变：`Table.putRecord/deleteRecord` → 既有路由，不新建并行写导出
   （字段键维护走表引擎既有账目，与 code DA119 同口径）。
3. 开关默认关（`ghidra.db.nativeL2IndexRow.enabled`）；关闭/回退整表切换，永不逐条混用。
4. 拒绝必须计数（`recordUnsupported`/`recordFallback`），不许静默回 Java。
5. 键语义单一真相在 Java（`IndexField` 编码、`AddressMapDB` 算术），内核只比较/存储字节。

## 3. 当前状态

- Phase 1：已落地（本批，见 DA129 证据条目）。
- Phase 2–4：未开工，按本计划顺序；每期完成补 DA 并同步本文件 §3 状态。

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

### Phase 2：变长索引点查与迭代补全 — 已完成（DA130）

- 交付：变长（0x34）点查原生化。内核 `compare_var_keys` 按 Java 字符串序
  （UTF-16 码元、null 最小）+ 签名主键比较，`KeyOrder::for_key_type(0x34/0x84)`
  接入；`FieldLeaf::key`/`FieldInterior::key` 统一回全存储编码（此前剥前缀
  与界格式不一致，null/空串在剥离后不可分）；Java `bounds()` 变长分支补长度前缀。
  截断（≥64）保留主表复核原逻辑。迭代补全经核查无余量：`startField` 四参形态
  全仓无生产调用方，既有 `(min,max,before)` 形态 LS-4 已原生服务，变长迭代
  Java 自身拒绝（UOE）故无差距。
- 门禁：Rust 变长比较/bounded var 扫描/raw-key 集成测试更新 + Java 变长点查
  等价（含前缀碰撞与截断双行甄别）全绿（见 DA130）。

### Phase 3：维护原生化（UC-C5 写侧）— 探针（DA131）+ 单叶 FFI（DA132）+ 分裂/内部分支（DA133）+ 变长路由（DA134）+ 固定宽维护（DA135）+ 全文件双向互读（DA136）完成

- 探针（DA131）：内核单叶变长插入/删除（`insert_var_key`/`delete_var_key`，镜像 Java
  `insertRecord`/`remove` 的尾部打包布局），与 Java 实际写出的 4091 字节叶逐字节相等；
  `FieldLeaf::key`/`FieldInterior::key` 统一回全存储编码（此前剥长度前缀，与界格式不一致，
  且 null/空串在剥离后不可分）。

- 内核：字段键节点写路径（FieldLeaf/Interior 的插入/删除/分裂，节点字节格式
  须与 Java `FixedKeyRecordNode`/`VariableKeyRecordNode` 互读——以
  `dbdump --verify` oracle 与 Java 读回双向门禁钉住）；
  `gn_table_open` 字段键表打开语义与 `NativeTableStorage` 白名单扩展
  （`useLongKeyNodes` 谓词的替代判据）。
- Java：`FieldIndexTable.addEntry/deleteEntry` 在开关开且表已原生时路由内核，
  失败整表回退（不半维护）；开关默认关。
- 门禁：增删改后索引与主表一致性（`Table.isConsistent`）、回滚/undo 后索引可见性、
  旧库（Java 写）与新库（内核写）互读、Symbols 全分析语料摘要对拍（DA82 harness 复跑）。

### Phase 4：查询面审计、默认开关裁决、收口 — 审计完成（DA140），默认不翻

- `SymbolManager` 热查询逐条对账（`getPrimarySymbol`/`getSymbols(String)`/
  `getSymbols(Namespace)`/迭代器族），拒绝计数清零或显式登记豁免。
  对账结论（DA140）：读路径同库逐符号零不一致、写侧同序工作收敛；
  语料级 digest 分歧未归因（双设置内均不稳定，ON 系统性偏少 ~400 行），
  翻默认前置条件未满足。拒绝计数仅剩变长扫描（Java 自身拒绝同型，parity）。
- 开关 A/B 性能（索引占采样 CPU 4.1% 为上限收益，§9.11）：语料跑 ON 45.8s vs
  OFF 47.3s（单跑，含方差，不足以定论）；正式 A/B 待分歧归因后同程序打包做。
- 收口 DA + `STAGE-INDEX` LS-3 行更新（master 侧，合入时做）。

## 2. 不变量（每期不得破坏）

1. ABI 只追加；`.gbf` 字节布局不变（双向兼容是 Phase 3 的硬门禁）。
2. 写唯一路径不变：`Table.putRecord/deleteRecord` → 既有路由，不新建并行写导出
   （字段键维护走表引擎既有账目，与 code DA119 同口径）。
3. 开关默认关（`ghidra.db.nativeL2IndexRow.enabled`）；关闭/回退整表切换，永不逐条混用。
4. 拒绝必须计数（`recordUnsupported`/`recordFallback`），不许静默回 Java。
5. 键语义单一真相在 Java（`IndexField` 编码、`AddressMapDB` 算术），内核只比较/存储字节。

## 3. 当前状态

- Phase 1：已落地（DA129）。
- Phase 2：已落地（DA130）。
- Phase 3：探针（DA131）+ 单叶 FFI（DA132）+ 分裂/内部分支（DA133）+ 变长路由（DA134）+
  固定宽维护（DA135）+ 全文件双向互读（DA136）已落地；Phase 3 收口（更新/chained/摘除索引路径不必需，见 DA136）。
- Phase 4：审计完成（DA140），默认不翻；余项为 digest 分歧归因 + 正式 A/B（打包裁决时）。

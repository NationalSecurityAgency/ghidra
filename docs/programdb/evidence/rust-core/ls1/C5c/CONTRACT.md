# T1 LS-1 C5c 完工契约：内核 mapped 读写接线

日期：2026-12-16。范围：把 C5a 注册镜像接到内核读写路径——单块
`gn_mem_get_into`/`gn_mem_put_into` 与跨块 `gn_mem_get_bytes_at`/
`gn_mem_put_bytes_at` 对已注册的 mapped 子块走内核服务（源块自身
`plan_read`/`plan_write` + 注册映射），未注册仍返回 `-12` /
`NOT_SERVED` 留给 Java 壳。设计稿
`docs/programdb/design/t1-ls1-c5-mapped-sink-design.md` §2.3/§2.4/§2.5、
§3.2/§3.3、§4/§4.2；裁定 `C5bc/RULINGS.md` OQ-6..OQ-13；RECON
`C5bc/RECON.md` §3。

## 1. 落点（file:line，最终 fmt 后）

`native/ghidra-native/src/db/mem_mapped.rs`（新增接线层，约 +580 行）：

- `map_offset` :242——`mapping_scheme` 解码（低 7 位分子/2:1≈1:1、
  高 7 位分母；`0` 保留 1:1），溢出 `-23`；注册期非法比 `-22`
  （C5a 既有）。
- `mapped_records` :327——克隆注册镜像（C5a 既有，跨文件锁序纪律沿用）。
- `source_hit` :838——源解析走 `find_block_for_read(source_space,
  source_base)`，镜像 kind 为权威；未命中 → `-23`；源块在 `find` 层
  缺失表现为 `-23`，源内缺失经源块 `plan_read`/`plan_write` 自然
  透传（`-12`/普通 `-13`）。
- `GN_MEM_UNAVAILABLE=-13` :851 与 `unavailable()`（`ffi_mem` 常量
  私有，沿用其镜像纪律，值冻结）。
- `mapped_span_covered` :870 / `mapped_record_width` :891——计划期
  覆盖判定（byte 记 `sub_length`、bit 记 `bit_length`），供
  `plan_spans` 同锁内联调用（`plan_spans` 持注册表锁，不可重锁）。
- `push_mapped_frame` :917——调用持有环栈，粒度 `(block_id,
  sub_offset)`，命中 `-21`（OQ-8 统一）。
- `mapped_read_into` :939 / `mapped_write_from` :982——入口：取
  覆盖记录、压帧、按记录 `kind` 分派 byte/bit；无记录 → `-12`；
  源缺失 → `-13`。
- `mapped_missing_prefix` :1025——跨块只读的 servable 前缀计算
  （按记录宽服务逐字节/逐位推进，首个 `-12`/`-13`/`-21`/`-23` 停点）。
- `byte_get_stack` :1074 / `byte_get_stack_inner` :1092、
  `byte_put_stack` :1153 / `byte_put_stack_inner` :1171——字节映射
  全量计划后经 `plan_read`/`write_spans_stack` 一次拷贝；源缺失
  `-13` 在本层拦截（`-12` 表示源内不可达面，透传）。
- `bit_get_stack` :1227 / `bit_get_stack_inner` :1245、
  `bit_put_stack` :1300 / `bit_put_stack_inner` :1318——位映射
  LSB-first 逐位（视图 bit → dst 字节 0/1 / 源位字段置位清零）。

`native/ghidra-native/src/db/ffi_mem.rs`（约 +285 行）：

- `plan_spans` :780 起 :816-856——mapped span 同锁内联覆盖判定，
  未覆盖 → `-12`（OQ-9①：未注册单块保持 `-12` 且实际越界同样
  `-12`，不伪装 `-13`）。
- `plan_read` :917、`plan_write` :944（Uninitialized/FileBytes
  无记录拒写保留）、`plan_write_prefix` :1024——mapped spans 现可
  通过计划；截断计数不修（OQ-11）。
- `put_spans` :1093 薄封装保留，`put_spans_stack` :1109 承担栈
  传递：mapped 目标经 `mem_mapped::mapped_write_from`， served !=
  len → `-13`。
- `write_spans` / `write_spans_stack` :1325/:1342——mapped 分支
  经 `mem_mapped::mapped_read_into`；`Unrouted` 独占
  `unreachable!("plan_read produces no Unrouted spans")` :1432
  （OQ-6）；bit 段文案不动（OQ-12）。
- `read_block_into` :2058、`write_block_into` :2350——mapped 块头
  不再直达不可达面，走 block-local 读写并按既有映射回 status。
- `cross_read_checked` :2092：mapped head 放行内核（:2140）；
  `-12` → `READ_NOT_SERVED(2)` :2152；已注册源缺失 `-13` 经
  `mapped_missing_prefix` → `READ_NO_BYTES(1)`，`end_addr` =
  首个失败 mapped 地址（:2160-2188）；`-21`/`-23` → `NO_BYTES`
  永不 `INTERNAL`（:2197-2203）；普通链 `-13` 仍 INTERNAL（:2204）。
- `cross_write_checked` :2397：mapped head 放行内核（:2448）；
  `-12` → `WRITE_NOT_SERVED` :2462；`-21`/`-23`/已注册源缺失
  `-13` → `NOT_SERVED` 并保留已写前缀（:2474-2489，其中 `-13`
  经 `mapped_span_covered` 与普通链 `-13` 区分，:2482）；普通链
  `-13` 仍 INTERNAL 带前缀（w9）。

`native/ghidra-native/src/db/mem.rs`：`Span` 新增 `block_offset`
（:132 字段、:290 填充 `offset + consumed`）——计划/拷贝层定位
跨度块相对起点用，不改变既有 spans 语义。

## 2. 语义要点

- 未注册 mapped：单块计划 `-12`；跨块 `NOT_SERVED(2)`、count 保持
  已服务前缀、`end_addr` 为 mapped 块起点（r4/r4b/w6 形态不变）。
- 已注册源缺失：单块 `-13`；跨块读 `NO_BYTES(1)`、servable 前缀
  已拷贝、`end_addr` = 首个失败 mapped 地址，rc = `GN_OK`；跨块写
  `NOT_SERVED(2)`、已写前缀保留。
- 环：`(block_id, sub_offset)` 粒度，`-21`（读的 `NO_BYTES`/写的
  `NOT_SERVED`，不回 `INTERNAL`）。映射比非法 `-22`（注册期冻结，
  覆盖 `3:2` 与 `2:3`）。
- 源定位：`find_block_for_read(source_space, source_base)`；源内
  实际字节走源块自身 `plan_read`/`plan_write`，禁止直连 chain 或
  行内编码器；同锁内联覆盖判定防注册表重锁死锁。
- 非规范 1:1（scheme 129）与 127:127 按比例解码可读；bit 视图
  逐位展开（dst 字节 0/1）与 LSB-first 置位。
- 事件（OQ-7 目标块视角）：源块递归写路径不另发事件；唯一
  bytes-changed 由最外层目标块入口 `emit_bytes_changed`
  （单块 :1254、跨块经 `write_block_into` :2373 每块一次）以
  目标块 `(space, base+offset)` 发射——源地址无事件。直读 Java
  `MemoryBlockDB.putBytes` 确认其事件确实在目标块层发出（OQ-7
  裁定一致），实现与之对齐；多 mapped 事件语义未改。
- 不变量（OQ-10/11/12）：split 门/尾行/join/to_initialized/
  `remove` 不动；C5a 导出与码值 `-20..-23` 不动；ABI 不 bump；
  不改 Java/闸门脚本/DLL/switch 默认/.gbf 布局；bit split 文案
  不动；C2c 截断计数不修。
- `-20`：`mem_mapped` 既有 unsupported 码，C5c 未新增触发面。

## 3. 测试（红 → 绿）

新文件 `native/ghidra-native/tests/mem_mapped_read_write_no_jvm.rs`
（17 例）：单块 byte 1:1 读/写落源+目标事件、scheme 129 端到端、
127:127 可读、注册 `3:2` → `-22`、bit LSB-first 读/写、自环
`-21`、基址溢出 `-23`、源缺失单块 `-13`、未注册 `-12`、跨读/跨写
已注册内核服务、Buffer→mapped 混合窗口、源缺失跨读 `NO_BYTES`
带前缀、跨读环 `NO_BYTES`(非 INTERNAL)、wire/status 守卫。

红相（HEAD 基线，日志
`logs/red-c5c-new-tests.log`）：**14 failed / 3 passed**——14 例
注册后内核服务断言以 `-12`/NOT_SERVED 失败，3 例本应通过的旗
（注册期 `-22`、未注册 `-12`、wire 守卫）在基线即绿。

绿相（`logs/green-c5c-new-tests.log`）：**17 passed**。
全量 `cargo test --offline`（`logs/green-cargo-test-full.log`）：
lib 635 + 各 target 全绿（含 mem_crossblock_read/write、
mem_mapped、mem_struct、mem_file_bytes_layered、mem_events），
rc=0。r4/r4b/r8b、w6/w6b 是【未注册】NOT_SERVED 的现有钉子，
与 OQ-9 一致，保留不改；其注册后对照由新文件承接。回归修复：
跨块写 `-13` 与普通链 `-13` 区分（`mapped_span_covered` 门），
w9 恢复 INTERNAL（`logs/green-c5c-write-fix-rerun.log`）。

## 4. 门禁

- `cargo fmt --check` → 0（`logs/green-cargo-fmt-check.log`）。
- `check-header-exports.ps1` → declarations=306 exports=306 PASS
  （`logs/green-header-exports.log`）。
- `cargo test --offline` 全量 rc=0。

## 5. 与 RULINGS 的偏差

- 无范围外偏差；一处实现内收敛：跨块写的 mapped 源缺失 `-13`
  以计划覆盖门与普通链 `-13` 区分（w9 钉子要求 INTERNAL），
  状态语义与 OQ-9④ 一致。
- `plan_write_prefix` 注释（:1018）仍写「mapped/`Unrouted`
  spans」为既有拒面，实际经 `plan_spans` 现可计划——仅文档滞后，
  未改行为；建议后续顺手更新，属非功能项。

## 6. 残余（本单元外）

- C5d：Java 签名注册接线（`gn_mem_mapped_register` 驱动）、注册
  重推（`registerMapped` 重入）、ABI minor bump 决策、split/
  join 后注册一致性。
- C5e：Java oracle 对拍（README 套件）。
- OQ-10 双向写检查留壳：内核只供 resolve/unmap 纯函数（C5a
  既有），写期检查在 C5d 决定。

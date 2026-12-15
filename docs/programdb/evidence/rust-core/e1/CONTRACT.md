# LS-2 E1 内核事件面 — 单元完成记录

日期：2026-12-15　设计：`docs/programdb/design/t1-ls2-code-events-design.md`（§3 ABI、§8.1/§8.2 测试判据）　裁决：DA182　状态：内核侧已落地待整合（ABI minor bump 与 DLL 重建由 lead 在 E0/E1 收口时统一做）

## 搬运了什么

- 事件类型 18/19/20：`GN_EV_CODE_BLOCK_ADDED=18`、`GN_EV_CODE_RANGE_REMOVED=19`、`GN_EV_CODE_ROW_REPLACED=20`
  （`native/ghidra-native/src/db/events.rs:63-74`），1–17 数值不变。
- 结构体 `GnCodeEventDetail`（`events.rs:147-170`）：`#[repr(C)]`，48 字节 / align 8，
  `seq@0, addr1@8, addr2@16, table_num@24, row_key@32, flags@40`；`gn_event` 48B、`GnMemEventDetail` 48B 一字不动。
- 队列：`EventQueue.code_details: HashMap<i64, GnCodeEventDetail>`（`events.rs:234`），`push_code_detailed`
  （`events.rs:313-343`）沿用既有 `seq/txn/visible/suppressed/depth` 盖章规则，`clear` 同时清两张详情表
  （`events.rs:406-407`），`code_detail(seq)` 只读（`events.rs:354-357`）。
- 记录入口：`Bm::record_code_event_detailed`（`native/ghidra-native/src/db/bmgr.rs:2450-2463`），不写表、不改 cache。
- 导出（`native/ghidra-native/src/db/ffi_events.rs:169-320`）：
  `gn_code_commit_block_added` / `gn_code_commit_range_removed` / `gn_code_commit_row_replaced`
  （签名 `(bm, table_num, key, addr1, addr2, flags, *err)`，每次恰追加 1 条事件，成功 `*err=0` 返回 GN_OK）
  与 `gn_code_event_detail(bm, seq, out)`（只读、不消费队列）。
- 头文件：`native/ghidra-native/include/ghidra_native_db.h:2458-2501` append-only 追加 `gn_code_event_detail` 与 4 个导出声明。
- 地址合法性：`is_valid_code_address`（`events.rs:441-445`）——`(space<<48)|offset` 编码覆盖 `0..=i64::MAX`，
  故 `GN_EVENT_NO_KEY` 或任何非负值合法，其余负值 `-4` 且不入队。

## 钉住的不变量

1. 三个提交导出各追加恰 1 条事件；`seq` 连续不重不漏；`visible` 由队列统一按 `events_set_enabled` 盖章；
   suppressed 期仍入队、`visible=0`、计数加一、`gn_event_clear` 不复位 `suppressed_count`。
2. `gn_code_event_detail` 只读：poll 后详情仍在；`gn_event_clear` 后、未知 seq、1–17 任何类型 → `-5`；
   NULL/未对齐 out → `-4`；坏句柄 `-100`、关闭 `-3`。
3. 地址非法（负值且非 NO_KEY）→ `-4` 且队列无新增事件；`err == NULL` → `-4`。
4. `GnCodeEventDetail` 48B/align 8，偏移 0/8/16/24/32/40；`gn_event` 与 `GnMemEventDetail` 偏移回归不变。
5. 队列不丢：批量 200 条提交循环 poll 取尽，seq 不重不漏。

## 证据（四元组 = passed/failed/errors/skipped 或 Rust 计数）

- 红：`logs/e1-red.log`（实现前，`tests/code_events_no_jvm.rs` 导入失败：`unresolved imports ... gn_code_commit_block_added`）。
- 绿：`logs/e1-green.log` — `cargo test --offline --test code_events_no_jvm`：7 passed / 0 failed。
- 回归：`logs/e1-regression.log` — 全量 `cargo test --offline --manifest-path native/ghidra-native/Cargo.toml --no-fail-fast`：
  24 个 test binary / 843 passed / 0 failed，退出码 0；`cargo fmt -- --check` 干净。
- 头文件导出对账：`docs/programdb/tools/check-header-exports.ps1` → `declarations=298 exports=298` PASS。

## 偏差与未决

- **ABI minor 未 bump**：`GN_ABI_VERSION` 仍 `0x0001_0002`（`native/ghidra-native/src/lib.rs:43` 未动），
  Java `NativeMemoryView.EXPECTED_MINOR` 仍 2；按 DA182 在 E0/E1 收口时由 lead 统一 bump 到 `0x0001_0003` 并重建复制 DLL。
  E1 未跑 Java 测试（E0 子代理当时正在用现有 Java 测试，DLL 不可换），也未复制 DLL 到 `Ghidra/Framework/DB/build/os/win_x86_64/`。
- **地址非法判据**：编码空间为 `0..=i64::MAX`（位 63 永不复用），因此「编码越界」等价于「负值且非 `GN_EVENT_NO_KEY`」，
  没有额外的 space/offset 分字段校验（与 LS-1 解码函数口径一致）。
- 未做 E2 Java 壳接线（`NativeMemoryView` 绑定、`CodeManager` 六处、`ProgramDB` old-cu 侧通道、二选一开关），按设计另行派发。

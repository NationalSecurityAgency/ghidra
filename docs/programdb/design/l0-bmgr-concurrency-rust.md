# L0 · BufferMgr 句柄并发缺陷修复（Rust 侧）

日期：2026-11-27
范围：`native/ghidra-native/src/db/ffi_bmgr.rs`（C ABI 与 `include/ghidra_native_db.h` 不变）
依据：`docs/programdb/design/l0-abi-draft.md:227`——"同一个句柄允许跨线程调用 … Rust 内部对每个句柄加一把 Mutex"

## 1. 修复前（before）

句柄表 `static HANDLES: LazyLock<Mutex<Table>>` 的每个 `Slot` 以 `Option<Bm>` 直接存值，`taken: bool` 标记"已被调用取走"。每个导出都用 `take_bm(h)` / `put_bm(h, bm)` 成对包住调用体：

- `take_bm`：锁表 → 校验 `slot_index(h)` + `handle_gen(h)` → 若 `slot.taken` 则 `set_err("handle is in use", GN_E_ILLEGAL_STATE)` 并返回 `Err`；否则 `slot.bm.take()`、`slot.taken = true`。
- `put_bm`：把 `Bm` 放回并清 `taken`。

后果：调用期间 `Bm` 被**移出**槽位，同一句柄上的第二个并发调用不排队，而是立即 -7 `GN_E_ILLEGAL_STATE`。Java 侧把它映射成 `IOException`，`BufferMgr.releaseBuffer` 的 catch-all 随即把整个 manager 标成 corrupted（正是本缺陷的外部症状）。这与 ABI 草案要求的"per-handle mutex 排队"相反。

## 2. 修复后（after）

槽位改为共享、可加锁的句柄：

```rust
struct Slot {
    gen: u32,
    bm: Option<Arc<Mutex<Bm>>>,
    closed: bool,   // gn_bmgr_close 之后仍报 GN_E_CLOSED（替代原 take/put 的存在性语义）
}
```

新增/改写的内部函数（`ffi_bmgr.rs`）：

| 符号 | 行 | 作用 |
|---|---|---|
| `lock_bm(&Mutex<Bm>) -> MutexGuard<Bm>` | 130 | 取每句柄锁，中毒恢复 `.unwrap_or_else(\|e\| e.into_inner())`，与 `lock_handles()` 一致 |
| `closed()` / `bad_handle()` | 135 / 141 | 保持原有文案与错误码：`"buffer manager is closed"`/`GN_E_CLOSED`、`"bad handle"`/`GN_E_BAD_HANDLE` |
| `insert_bm` | 159 | 存 `Some(Arc::new(Mutex::new(bm)))`，`closed: false` |
| `lookup_cell` | 180 | 锁表 → 校验 `gen` 与 `closed` → `Arc::clone` → **返回时表锁已释放** |
| `with_bm` | 199 | `lookup_cell` → `lock_bm` → `is_disposed()` 复查 → 调用体 |

`take_bm` / `put_bm` 已删除；所有导出（原样不动地）经由 `with_bm` 执行。

### 2.1 固定锁序

```
全局表锁(lock_handles) → 校验 slot/gen → Arc::clone → 释放表锁 → 每句柄锁(lock_bm) → 调用体
```

表锁**绝不**跨每句柄锁持有，也**绝不**在持有每句柄锁时回过头去取表锁。因此：不同句柄互不串行；两把锁不存在相反取序，不会锁序反转死锁。

### 2.2 dispose / close 语义

- `gn_bmgr_close`（:248）：表锁内置 `closed = true` 并 `bm.clone()`；释放表锁后 `lock_bm(&cell).dispose()`。排队中的调用拿到句柄锁时用 `is_disposed()` 复查，直接返回 `GN_E_CLOSED`；后续调用在 `lookup_cell` 即被 `closed` 拦住。
- `gn_bmgr_dispose`（:277）：表锁内**移除槽位**并取出 `Arc`（后续调用 `GN_E_BAD_HANDLE`）；释放表锁后 `lock_bm(&cell).dispose()`。正在执行的调用持有自己的 `Arc` 克隆，`Bm` 因此活到该调用返回——无 use-after-free。`Bm` 没有 `impl Drop`（清理在 `Bm::dispose()` 里，幂等），`Arc` 的最后一个引用释放时 `Bm` 只析构一次；`dispose()` 由加锁的导出调用，重复调用不会二次执行。
- `dispose` 保持幂等：句柄未知时仍返回 `GN_OK`（与 `gn_bfile_dispose` 一致）。

## 3. 为什么 `"handle is in use"` 不再可达

该字符串与 `GN_E_ILLEGAL_STATE` 的"句柄在用"分支在 `ffi_bmgr.rs` 中已随 `take_bm`/`put_bm` 一起删除，不存在任何能产出它的代码路径：句柄解析只有两条失败路径——`bad handle`（`GN_E_BAD_HANDLE` = -100）与 `buffer manager is closed`（`GN_E_CLOSED` = -3）；同句柄并发调用改为在 `lock_bm` 上排队。`ffi_bfile.rs:179` 仍有同名文案，但那是 `gn_bfile_*` 句柄（不同模块、不同句柄表）的既有行为，未改动。

## 4. 回归测试

均在 `ffi_bmgr.rs` 的 `#[cfg(test)] mod tests`：

| 测试 | 行 | 证明什么 | 旧实现 | 新实现 |
|---|---|---|---|---|
| `concurrent_calls_on_same_handle_queue` | 1385 | 4 线程 × 100 轮，`Barrier` 对齐，每轮 `get_buffer_size` + `get_status_info` + `get_cache_stats` 全 `GN_OK`，且无 `"handle is in use"` / 无 -7 | FAILED（大量 `rc=-7 msg="handle is in use"`） | ok |
| `dispose_while_call_in_flight_is_safe` | 1468 | 两个线程持续调用同一句柄，主线程在第 10000 次完成后 `gn_bmgr_dispose`；在飞调用只能是 `GN_OK`/`GN_E_BAD_HANDLE`/`GN_E_CLOSED`，无 panic；之后调用返回 `GN_E_BAD_HANDLE`、`last_error()=="bad handle"`，`dispose` 幂等 | FAILED（并发另一方 -7） | ok |
| `serialized_calls_see_consistent_state` | 1535 | 4 线程 × 50 次 `create_buffer`+`release_buffer(dirty)`，返回 id 去重后恰 200 个、`get_allocated_count == 200` | FAILED（-7） | ok |

旧实现证据（临时把 `HEAD` 版本实现 + 新测试拼回工作区跑，随后已恢复）：三条均 `test result: FAILED`，失败信息为 `rc=-7 msg="handle is in use"`。

## 5. 门禁结果

- `cargo test --lib` → `test result: ok. 84 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s`（基线 81；连跑 3 次、并发三测 ×8 次均稳定）
- `cargo build --release` → exit 0，`Finished \`release\` profile [optimized] target(s)`
- `cargo clippy --lib` → 与改前完全一致：60 条既有 `clippy::not_unsafe_ptr_arg_deref` error（+7 条既有 warning，全部位于 `db/bmgr.rs`、`db/gbf.rs`，`ffi_bmgr.rs` 零告警）；改前改后 exit 均为 101，该门禁在本次改动前就不是 clean 的
- 唯一 warning 仍是既有的 `unused variable: e`（`src/db/bmgr.rs:1601`）

## 6. 残留风险

1. **`gen` 的 ABA**：`gen` 插入时固定为 1，`dispose` 只删槽位、不递增 `gen`，`next_index` 单调 `u32` 递增，仅在 2^32 次插入回绕后才可能复用同一 `(idx, gen)`。回绕时一个陈旧句柄可命中新 manager（ABA）。当前规模下不可达；若将来引入句柄回收/长生命周期进程，应在 `insert_bm` 用保存的 `gen` 递增。
2. **中毒恢复的语义**：`lock_bm` 用 `into_inner()` 继续，panic 过的调用可能留下半完成的 `Bm` 状态（与既有 `lock_handles` 的策略一致，实测未出现）。
3. **进程级 `gn_last_error()`**：错误文案是全局槽，测试并行时文案可能被其它测试覆盖；因此测试断言以返回码为主、文案为辅（`"bad handle"` 断言只出现在串行段之后）。
4. 每个句柄一把锁意味着**同句柄**调用完全串行（这是 ABI 要求的行为），吞吐依赖调用方不把长操作并发压在同一句柄上。

## 7. 刻意未做

未改 `include/ghidra_native_db.h`（C ABI 与导出签名不变）；未动 `Ghidra/**` Java 侧（corrupted 标记的上层行为不在本次范围）；未做 `gen` 递增/句柄回收（见残留风险 1）；未跑 gradle 构建；未提交。
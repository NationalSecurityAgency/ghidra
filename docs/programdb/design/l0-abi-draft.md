# L0 ABI 草案：gn_bfile_* / gn_bufmgr_*

日期：2026-11-25（Asia/Tokyo）
状态：**草案，待评审**
上游：`docs/programdb/design/l0-buffer-layer-design.md`（§3.3 ABI 约定）
参照：`docs/disassembly/impl/cpp-dll/ghidra_disasm.h`（已冻结的反汇编 Batch ABI）

---

## 0. 与现有 ABI 的一致性

| 约定 | `ghidra_disasm.h`（现有） | L0（本草案） | 说明 |
|---|---|---|---|
| 导出宏 | `GHIDRA_DISASM_API` | `GN_API` | 统一内核 `ghidra_native` 只用一个宏 |
| 句柄 | 不透明指针 `GhidraDisasmSession*` | **`uint64_t` 句柄**（slot map） | 改用整数句柄：Java 误传或重复释放时能返回 `GN_E_BAD_HANDLE`，而不是 UB |
| 返回值 | `int`，0 表示成功 | `int32_t`，0 表示成功，负数为错误码 | 正数保留给"成功但带信息"（例如 `checkpoint` 的 bool） |
| 错误详情 | `last_error(session)` | `gn_last_error()`，**thread_local** | 和 DA15 P0-3 修复的方向一致；不依赖句柄，句柄无效时也能取到 |
| 异常和 panic | 5 个导出全 try/catch | 所有导出用 `catch_unwind`，C++ 不参与 L0 | panic 映射成 `GN_E_INTERNAL` |
| 内存所有权 | 输出块由 `batch_free` 释放 | **调用方分配**，Rust 只读写调用方给的 buffer | L0 不返回由 Rust 分配的内存，只有一个例外（§3.4） |

---

## 1. 头文件（`ghidra_native_db.h`）

```c
#ifndef GHIDRA_NATIVE_DB_H
#define GHIDRA_NATIVE_DB_H
#include <stdint.h>

#if defined(_WIN32)
#  ifdef GN_EXPORTS
#    define GN_API __declspec(dllexport)
#  else
#    define GN_API __declspec(dllimport)
#  endif
#else
#  define GN_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t gn_handle;          /* 0 = 无效句柄 */
#define GN_NULL_HANDLE ((gn_handle)0)

/* ---- 1.1 通用 ---- */
GN_API uint32_t    gn_abi_version(void);       /* 主版本<<16 | 次版本；L0 = 0x00010000 */
GN_API const char *gn_last_error(void);        /* thread_local，UTF-8；指针有效期到本线程下次调用 gn_* 为止 */
GN_API int32_t     gn_last_error_kind(void);   /* 最近一次的错误码，等于上一次的返回值 */

/* 取消回调：返回非 0 表示已取消。ctx 由 Java 侧传入并原样回传。 */
typedef int32_t (*gn_cancel_fn)(void *ctx);
typedef struct gn_monitor {
  gn_cancel_fn is_cancelled;   /* 可为 NULL：不可取消 */
  void        *ctx;
} gn_monitor;

/* ---- 1.2 DataBuffer 的 ABI 视图（不迁移 DataBuffer，只做跨边界描述） ---- */
typedef struct gn_buf {
  int32_t  id;          /* DataBuffer.id；空块读出时为 -1 */
  uint8_t  empty;       /* DataBuffer.empty */
  uint8_t  dirty;       /* DataBuffer.dirty；get 返回后为 0 */
  uint8_t  _pad[2];
  uint8_t *data;        /* 调用方分配，长度必须等于 buffer_size；empty 时可为 NULL */
  uint32_t data_len;    /* 必须等于 buffer_size，否则返回 GN_E_ILLEGAL_ARG（"Bad buffer size"） */
} gn_buf;

/* ---- 1.3 LocalBufferFile ---- */
GN_API int32_t gn_bfile_create(const char *path_utf8, int32_t buffer_size, gn_handle *out);
GN_API int32_t gn_bfile_open(const char *path_utf8, uint8_t read_only, gn_handle *out);
GN_API int32_t gn_bfile_close(gn_handle f);
GN_API int32_t gn_bfile_dispose(gn_handle f);                  /* 幂等；释放句柄 */
GN_API int32_t gn_bfile_delete(gn_handle f, uint8_t *out_ok);  /* 对应 boolean delete() */

GN_API int32_t gn_bfile_is_read_only(gn_handle f, uint8_t *out);
GN_API int32_t gn_bfile_set_read_only(gn_handle f, uint8_t *out_changed);
GN_API int32_t gn_bfile_get_buffer_size(gn_handle f, int32_t *out);
GN_API int32_t gn_bfile_get_index_count(gn_handle f, int32_t *out);
GN_API int32_t gn_bfile_get_file_id(gn_handle f, int64_t *out);

GN_API int32_t gn_bfile_get(gn_handle f, int32_t index, gn_buf *inout);
GN_API int32_t gn_bfile_put(gn_handle f, int32_t index, const gn_buf *in);

/* 空闲块：两段式取数（先取长度再取内容），避免 Rust 分配内存 */
GN_API int32_t gn_bfile_get_free_indexes(gn_handle f, int32_t *buf, uint32_t cap, uint32_t *out_len);
GN_API int32_t gn_bfile_set_free_indexes(gn_handle f, const int32_t *idx, uint32_t len);

/* 用户参数 */
GN_API int32_t gn_bfile_get_param(gn_handle f, const char *name_utf8, int32_t *out);  /* 不存在则返回 GN_E_NO_SUCH_ELEMENT */
GN_API int32_t gn_bfile_set_param(gn_handle f, const char *name_utf8, int32_t value);
GN_API int32_t gn_bfile_clear_params(gn_handle f);
/* 参数名以 '\0' 分隔连续写入 buf；顺序=Java Hashtable.keys() 哈希桶序（§4 Q1 已核实，跨运行不稳定）；
   写头顺序由门面经 gn_bfile_set_param_order 传入（§1.3a） */
GN_API int32_t gn_bfile_get_param_names(gn_handle f, char *buf, uint32_t cap,
                                        uint32_t *out_bytes, uint32_t *out_count);

/* 长操作 */
GN_API int32_t gn_bfile_clone(gn_handle f, const char *dest_path_utf8, const gn_monitor *mon);

/* 静态工具：对应 LocalBufferFile.peek / poke */
GN_API int32_t gn_bfile_peek(const char *path_utf8, int32_t index, gn_buf *inout);
GN_API int32_t gn_bfile_poke(const char *path_utf8, int32_t index, const gn_buf *in);

/* ---- 1.4 BufferMgr ---- */
/* source_file 可为 GN_NULL_HANDLE（新建库）。cache_size 和 max_undos 填 -1 表示用默认值（4 MiB / 10）。 */
GN_API int32_t gn_bufmgr_create(gn_handle source_file, int32_t buffer_size,
                                int64_t cache_size, int32_t max_undos, gn_handle *out);
GN_API int32_t gn_bufmgr_dispose(gn_handle m, uint8_t keep_recovery_data);

GN_API int32_t gn_bufmgr_get_buffer(gn_handle m, int32_t id, gn_buf *inout);   /* 加锁计数 +1 */
GN_API int32_t gn_bufmgr_create_buffer(gn_handle m, gn_buf *inout);            /* 写回新 id */
GN_API int32_t gn_bufmgr_release_buffer(gn_handle m, const gn_buf *in);        /* 写回内容，锁计数 -1 */
GN_API int32_t gn_bufmgr_delete_buffer(gn_handle m, int32_t id);
GN_API int32_t gn_bufmgr_get_lock_count(gn_handle m, int32_t *out);
GN_API int32_t gn_bufmgr_get_buffer_size(gn_handle m, int32_t *out);

/* checkpoint 和 undo：bool 结果通过返回值 0/1 给出，负数为错误 */
GN_API int32_t gn_bufmgr_checkpoint(gn_handle m);
GN_API int32_t gn_bufmgr_at_checkpoint(gn_handle m);
GN_API int32_t gn_bufmgr_undo(gn_handle m, uint8_t redoable);
GN_API int32_t gn_bufmgr_redo(gn_handle m);
GN_API int32_t gn_bufmgr_clear_checkpoints(gn_handle m);
GN_API int32_t gn_bufmgr_set_max_undos(gn_handle m, int32_t n);
GN_API int32_t gn_bufmgr_get_undo_state(gn_handle m, int32_t *undo_cnt, int32_t *redo_cnt,
                                        int32_t *max_undos);

GN_API int32_t gn_bufmgr_get_mod_count(gn_handle m, int64_t *out);
GN_API int32_t gn_bufmgr_is_changed(gn_handle m);
GN_API int32_t gn_bufmgr_set_corrupted(gn_handle m);
GN_API int32_t gn_bufmgr_is_corrupted(gn_handle m);
GN_API int32_t gn_bufmgr_enable_precache(gn_handle m);

/* 保存。change_set 是 Java DBChangeSet，L0 期间不跨边界：
   Java 门面先把 change set 写进 Rust 提供的 BufferFile 句柄，再调用 save。见 §3.3 */
GN_API int32_t gn_bufmgr_can_save(gn_handle m);
GN_API int32_t gn_bufmgr_save(gn_handle m, const char *comment_utf8,
                              gn_handle change_data_file, const gn_monitor *mon);
GN_API int32_t gn_bufmgr_save_as(gn_handle m, gn_handle out_file,
                                 uint8_t associate_with_new_file, const gn_monitor *mon);

/* S3 冻结的保存面（与上面的草案不同，见 §3.4）：改成传“目标文件路径”，
   kernel 自己开/写/关该 .gbf；关联(associate)/重基由宿主门面在 Java 侧
   doSetSourceFile 完成，因为 Java 的顺序是 doSave → setReadOnly →
   saveCompleted → doSetSourceFile。comment 不上线（版本注释由
   ManagedBufferFile.setVersionComment 在 Java 侧保存），change set 由门面
   写进 getSaveChangeDataFile() 返回的 BufferFile（§3.3 不变）。 */
GN_API int32_t gn_bmgr_can_save(gn_handle bm);
GN_API int32_t gn_bmgr_save(gn_handle bm, const char *out_path_utf8, const gn_monitor *mon);
GN_API int32_t gn_bmgr_save_as(gn_handle bm, const char *out_path_utf8, const gn_monitor *mon);
/* indexProvider.getFreeIndexes()：两段式取数，供 Java 侧的 doSave 收尾
   (outFile.setFreeIndexes) 与 LocalManagedBufferFile 的 change-map 记账。 */
GN_API int32_t gn_bmgr_get_free_indexes(gn_handle bm, int32_t *out, uint32_t cap,
                                        uint32_t *out_len);

typedef struct gn_bufmgr_stats {
  int64_t cache_hits, cache_misses;
  int32_t low_buffer_count, allocated_buffer_count, free_buffer_count;
} gn_bufmgr_stats;
GN_API int32_t gn_bufmgr_get_stats(gn_handle m, gn_bufmgr_stats *out);
GN_API int32_t gn_bufmgr_reset_stats(gn_handle m);

/* 清理临时文件（静态） */
GN_API int32_t gn_bufmgr_cleanup_old_cache_files(void);
GN_API int32_t gn_bfile_cleanup_old_presave_files(const char *dir_utf8, int64_t before_now_ms);

/* L0-c 预留（本期不导出）：gn_bufmgr_take_recovery_snapshot / gn_bufmgr_recover /
   gn_bufmgr_can_recover / gn_bufmgr_clear_recovery_files / gn_vfile_* */

#ifdef __cplusplus
}
#endif
#endif
```

---

## 2. 错误码与 Java 异常映射

| 码 | 名称 | Java 异常 | 典型来源（Java 原文） |
|---|---|---|---|
| 0 | `GN_OK` | — | |
| 1 | `GN_TRUE` | — | bool 返回的 true（checkpoint、undo 等） |
| -1 | `GN_E_IO` | `IOException` | "Unrecognized file format"、"Corrupt file"、"File is read-only"、"Buffer size too small"、"Unsupported block size: N" |
| -2 | `GN_E_EOF` | `EOFException` | "Buffer index too large (i > n)"、"Free buffer index too large…"、"exceeds max-int" |
| -3 | `GN_E_CLOSED` | `ClosedException` | 对已 close 的文件调用 get/put |
| -4 | `GN_E_ILLEGAL_ARG` | `IllegalArgumentException` | "Bad buffer size" |
| -5 | `GN_E_NO_SUCH_ELEMENT` | `NoSuchElementException` | `getParameter` 时参数不存在 |
| -6 | `GN_E_CANCELLED` | `CancelledException` | monitor 返回已取消 |
| -7 | `GN_E_ILLEGAL_STATE` | `IllegalStateException` | 锁计数不为 0 时 checkpoint 等（具体以 BufferMgr 源码为准，待核实） |
| -8 | `GN_E_FILE_NOT_FOUND` | `FileNotFoundException` | 打开时文件不存在 |
| -100 | `GN_E_BAD_HANDLE` | `IllegalStateException`（"native handle disposed"） | 句柄无效或已释放；属于新增路径，Java 原版没有对应 |
| -101 | `GN_E_INTERNAL` | `IOException`（包装 panic 消息） | Rust panic；同时把门面标记为 corrupted |
| -102 | `GN_E_ABI` | `UnsatisfiedLinkError` | `gn_abi_version` 主版本不匹配；Java 启动时检查并回退到 Java 后端 |

规则：
- **消息文本**：Rust 端用与 Java 原版完全一致的模板生成消息（见上表）。门面原样把消息放进异常，G1/G4 依赖这一点。
- 后端只要返回负数，`gn_last_error()` 就保证非空。
- `GN_E_INTERNAL` 不允许出现在 G1–G5 中，一旦出现即判为 FAIL。

---

## 3. 语义与所有权细则

### 3.1 句柄
- 句柄 = slot 索引（低 32 位）+ generation（高 32 位）。复用的 slot 会递增 generation，所以已释放的旧句柄一律返回 `GN_E_BAD_HANDLE`。
- `dispose` 是幂等的：第二次调用返回 `GN_OK`，因为 Java 的 `dispose()` 允许重复调用。
- Java 门面用 `Cleaner` 兜底释放（替代 `BufferMgr.finalize()`），`dispose()` 仍是主路径。

### 3.2 buffer 拷贝
- `gn_bfile_get` / `gn_bufmgr_get_buffer`：Rust 把数据写进 `inout->data`（调用方提供），并设置 `id/empty/dirty=0`。
  - 若 `data == NULL` 且块非空，返回 `GN_E_ILLEGAL_ARG`。门面负责先分配好数组，这对应 Java 原版里"data 为 null 就 new byte[bufferSize]"的行为。
- `put` / `release_buffer`：Rust 只读 `in->data`，调用返回后不会再持有这个指针。
- Java 侧：`DataBuffer.data` 是 `byte[]`。门面可以选两种做法：
  - (a) 在 confined Arena 里分配一段 `MemorySegment`，调用前后用 `MemorySegment.copy` 拷贝；
  - (b) 让 Rust 直接写堆数组，这需要 JDK 22+ 的 heap segment 加 `Linker.Option.critical(true)`。
  - **建议先用 (a)，按 G6 的结果再决定是否改 (b)**。

### 3.3 DBChangeSet 不跨边界
- `BufferMgr.save(comment, changeSet, monitor)` 里的 `changeSet` 是 Java 接口，`DomainObjectDBChangeSet` 等是外部实现。
- 门面做法：先用 Java 回调把 change set 写进一个临时 `BufferFile`（这个文件本身也是 `gn_bfile` 句柄），再把句柄传给 `gn_bufmgr_save`。这样 Rust 永远不需要回调 Java 接口，只有 `gn_monitor` 这一个 upcall。

### 3.4 唯一的 Rust 分配
- 只有 `gn_last_error()` 返回的字符串是 Rust 分配的，由 thread_local 缓冲区持有，调用方不需要也不能释放它。

### 3.5 线程
- 同一个句柄**允许跨线程调用**，因为 Java 对象可能被多个线程使用。Rust 内部对每个句柄加一把 `Mutex`。
- Java 门面上原有的 `synchronized` 保留，锁的嵌套顺序是先 Java 锁再 Rust 锁，不存在反向加锁的情况。
- monitor 回调在**调用线程**上执行，Rust 不会自己创建线程去回调 Java。

### 3.6 字节序与路径
- 磁盘格式一律大端（和 Java `RandomAccessFile` 一致）。ABI 内存里的整数用平台原生字节序。
- 路径用 UTF-8。Windows 下 Rust 转成宽字符路径，支持长路径（`\\?\` 前缀由 Rust 处理）。

### 3.7 S3 保存面（已实现，2026-11-26）
- **ABI 从"句柄"改成"路径"**：`gn_bmgr_save(bm, out_path_utf8, mon)` / `gn_bmgr_save_as(bm, out_path_utf8, mon)`。S1/S2 冻结草案里的 `comment_utf8`、`change_data_file`、`associate_with_new_file` 三个参数全部去掉：
  - `comment` 只用于 `ManagedBufferFile.setVersionComment`（Java 侧版本文件元数据，不在 `.gbf` 里），门面在调用前已写好，kernel 无需知道；
  - `change set` 仍按 §3.3 不跨边界——Java 门面在 `doSave` 之后把它写进 `getSaveChangeDataFile()` 返回的 `BufferFile`（这条路径 S3 未改动）；
  - `associate` 是"门面换源"语义，Java 的顺序是 `doSave → outFile.setReadOnly() → saveCompleted → doSetSourceFile`，若 kernel 在写完后自己重开元数据会早于 Java 的 flush/rename，故留在宿主。
- 传路径而不是 `gn_bfile` 句柄，是因为 S2 之后 `LocalBufferFile` 默认走 Java 实现（`ghidra.db.nativeBuffers.enabled` 默认 false，JUnit/双模也只在 `ghidra.db.nativeBufferMgr` 面开），宿主持有的目标对象往往没有 native 句柄；kernel 用 `BufferFile::create/open` 自行开、写、关（与 `LocalBufferFile.put/writeHeader` 的落盘结果等价）。
- **目标文件三种形态**：长度 0 = `new LocalBufferFile(file, bufferSize)` 尚未写头 → `create`；非空且能解码 `.gbf` → `open`（`preSaveCnt>0` 时按 Java 条件只重流有变化的 buffer）；非空但不是 `.gbf` = `LocalManagedBufferFile.PreSaveTask` 只写了 buffer 还没 flush 头 → `save` 路径直接 `create` 重来（kernel 反正会流全部已分配 buffer），`saveAs` 路径不允许（目标必须空）。
- **新增 `gn_bmgr_get_free_indexes`**：两段式取数（同 `gn_bfile_get_param_names` / `gn_bmgr_get_status_info`）。用途不是 kernel 写盘（kernel 自己会写 free chain），而是 Java 侧收尾：facade 把 free 列表补进 `LocalBufferFile` 的内存态、并给 `LocalManagedBufferFile` 补 change-map 记账。
- **Java 侧的内存态重同步**：kernel 直接写文件后，宿主 `LocalBufferFile` 对象的 `fileId/bufferCount/freeIndexes/userParms` 仍是旧值，若直接 `flush()/setReadOnly()` 会写回旧头。因此新增包内方法 `LocalBufferFile.reloadFileState()`（= 重跑 `readHeader()`）与 `LocalManagedBufferFile.nativeBufferWritten(index)`（= `versionBufferIfNeeded` + `changeMap.bufferChanged`，与 `put()`/`LocalManagedOutputBlockStream` 一致）。
- **错误**：`"Save not allowed"`（save 无 source）、`"Corrupted BufferMgr state"`、`"Attempted save while buffers are locked"` / `"Attempted saveAs while buffers are locked"`、`"Empty buffer file must be provided"`，取消 → `GN_E_CANCELLED`（-6，S3 新增到 `BmErrorKind::Cancelled`）。

---

## 4. 待核实 → 核实结论（2026-11-26 recon，证据全文见 `l0-recon-findings.md`）

| # | 问题 | 结论 |
|---|---|---|
| Q1 | `getParameterNames()` 用的容器和返回顺序 | **已关闭**：`Hashtable<String,Integer>`（`LocalBufferFile.java:110`），返回 `keys()` 哈希桶序（`:332-341`），`writeHeader` 按该序写（`:525-537`）。非插入序、非排序、跨运行/JDK 不稳定 → **写头参数顺序必须由 Java 门面传入**（新增 ABI 入口见 §1.3a），Rust 不得自行推导/排序；G2-byte 因此连 Java 自身跨运行都不保证，G2-sem 为硬门禁 |
| Q2 | `freeIndexes` 顺序语义 | **已关闭**：内存数组恒升序（`setFreeIndexes` 内 `Arrays.sort`，`LocalBufferFile.java:348-352`）；落盘为 LIFO 链：`writeHeader` 升序遍历 `putFreeBlock(index, prev)`（`:509-513`），每块链向更小 index，`-1` 终止，头字段=最大 free index（`:522`）；读侧走链后重排序（`:543-568`）。Rust：写 first-free=max、链递减、数组升序 |
| Q3 | `BufferMgr` 异常条件与消息 | **已关闭（主要路径）**：`IllegalStateException` 仅 `BufferMgr.java:710` "pre-cache thread already active"；`IllegalArgumentException` `:1788` "Buffer size mismatch"、`:1923` "Empty buffer file must be provided"；其余均 `IOException`（"Corrupted BufferMgr state" `:1919` 等、"Save not allowed" `:1834`——注意 javadoc `:1817-1818` 误写 IllegalStateException，以代码为准）。错误码表 -7 行按此收窄 |
| Q4 | 非 native `BufferFile` 传入 `BufferMgr` | **裁决**：整体走 Java 后端（ctor 接受任意 `BufferFile` `:178/:190/:203-212`，但 `save` 要求 `ManagedBufferFile` `:1833`、`setDBVersionedSourceFile` 要求 `LocalManagedBufferFile` `:1783-1786`）。native 后端只接 native 句柄来源 |
| Q5 | protected/包内方法被子类依赖 | **已确认依赖**：`LocalManagedBufferFile` 覆写包内 `putFreeBlock`（`LocalManagedBufferFile.java:263-273`，super `:268`）、内部 `LocalOutputBlockStream`（`:962-996`）、大量 `super.get/put/setReadOnly/close/delete/getInputBlockStream`（`:311/:328/:375/:410/:442/:1010`）。门面必须保留这些 hook 的可覆写性；`LocalManagedBufferFile` 非版本子集纳入 L0-a |
| Q6 | `InputBlockStream`/`OutputBlockStream` 是否 native 化 | **裁决（维持建议）**：L0-a 留在 Java，在 native 句柄上用 get/put 模拟；静态工厂按实现分支（`LocalBufferFile.java:968-1031`），远程走 handles（`RemoteBufferFileImpl.java:327-369`），不受影响 |

### 1.3a 新增 ABI 入口（Q1 裁决，草案待实现）

```c
/* 写头前由 Java 门面传入参数名顺序（Hashtable.keys() 序）。
   names 为 '\0' 分隔连续 UTF-8；count 为参数个数。
   Rust 按此顺序写头；未调用时按 set_param 的调用顺序（仅测试用）。 */
GN_API int32_t gn_bfile_set_param_order(gn_handle f, const char *names, uint32_t count);
```

### 1.3b 新增 ABI 入口（rename 修复，2026-11-27）

```c
/* Java 门面在磁盘上改名后（LocalBufferFile.renameFile -> File.renameTo），把仍打开的
   句柄指到新路径。新路径必须已经指向改名后的文件：否则 GN_E_IO（不允许把句柄静默
   指向另一个文件）；已 close 的句柄返回 GN_E_CLOSED。只改 path，打开句柄、内存头
   状态和 read_only 标志都不变。用于修复 setReadOnly/delete 仍按旧路径操作导致的
   ENOENT 与 "File is read-only" 清理失败。 */
GN_API int32_t gn_bfile_set_path(gn_handle f, const char *path_utf8);
```

---

## 5. 版本策略
- `gn_abi_version()` 主版本变化 = 破坏性变更；次版本变化 = 只新增函数。
- Java 门面启动时检查主版本。不匹配就记一条警告并回退到 Java 后端，**不让应用失败**。
- L0-c 新增的恢复和版本函数只升次版本。
- §1.3b 的 `gn_bfile_set_path` 是纯新增入口：主版本不变，`GN_ABI_VERSION` 仍为
  `0x00010000`（Java 只校验主版本，且该符号在门面里是可选的：旧 DLL 没有它时
  `renameFile` 退回 Java 实现，见 `LocalBufferFile.renameFile`）。

---

## 6. 下一步
- [x] 关闭 Q1–Q3（读 `LocalBufferFile` / `BufferMgr` 源码）→ `l0-recon-findings.md`
- [x] 决定 Q4：非 native 的 `BufferFile` 整体走 Java 后端
- [x] 写 `gbf.rs` 编解码，加上 G0 fuzz 和 G2-sem 往返测试骨架；~~G2-byte 仅在导出工具证明 cheap 时补充~~ **G2-byte 已由 DA27 永久废弃**（Java 自身两次运行就差 27,387 字节），不再作为门禁（注意 Q1：参数序由门面传入，`gn_bfile_set_param_order`）
- [ ] Java 门面原型：`LocalBufferFile` 委托 `NativeBufferBackend`（保留 Q5 列出的子类 hook）

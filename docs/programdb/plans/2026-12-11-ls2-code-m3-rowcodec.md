# LS-2 code-M3（三主表行编解码所有权）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 `Instructions` / `Data` / `Comments` 三张主表的行体（wire body）编码与解码只由 Rust 内核实现，Java 侧退回「提取/填回字段值 + 调用既有 `gn_table_put` / `gn_table_delete`」，并用逐字节等价、回滚/undo 可读性、路径计数器三条门禁钉住。

**Architecture:** 不新增 `gn_code_*_put/delete`，写仍然走 `Table.putRecord` → `putNativeRecord` → `gn_table_put`（唯一写路径与唯一账目）。在 `NativeTableStorage.put` 的编码点和四个解码点插入 `NativeCodeRowCodec`：命中的 code 表交给 `gn_code_*_encode` / `gn_code_*_decode`，未命中仍用 `DBRecordCodec`（Java 基线）。新行为由 `-Dghidra.db.nativeCodeRowCodec.enabled`（默认 false）控制，关开关即回到现行为。

**Tech Stack:** Rust（`native/ghidra-native`）、C ABI（`ghidra_native_db.h`）、Java FFM（`db.NativeTableStorage`）、JUnit 4（`:DB:test`）、PowerShell 静态门禁。

---

## 0. 前置结论：M2 已关账，回退原因已查清（本计划不做 M2）

结论：**M2 不需要重做**。`f3dd33ce96` 回退的原因成立，后续已按新口径关账（DA105），本次在 `5b74dd1bb7` 上复跑门禁 10/10 PASS。

- 回退原因（`f3dd33ce96` 提交信息 + `design/l2-slice-code-design.md` §3.4 + `decision-log.md` DA105）：原 M2 Task 1–3 的前提「三主表写入仍由 Java 编码后落盘」为假。`Table.putRecord`（`Table.java:1292-1310`）自 `003895bcc9` 起就路由到 `putNativeRecord` → `NativeTableStorage.put` → `gn_table_put`；`deleteRecord`（`:1460`）同理。再建六个 `gn_code_*_put/delete` 只会造出 (§4.3) 禁止的第二条写路径，且不更新 `rootBufferId` / `recordCount` / `maximumKey` 三笔账目。
- 后续交付（`fd1f6c3c70`、`c654b2e19b`、DA105）：Task 4 取消（DA27 §4 已废弃 `.gbf` 字节相等），Task 5 用确定性变更语料取得三表 12 个摘要全同（`evidence/l2-code/20261210-code-mutation/`），Task 6 把门禁扩到 10 项并逐个做变异体红测。
- 当前复跑（2026-12-11，HEAD `5b74dd1bb7`）：`verify-code-m1.ps1` → `RESULT PASS`，10/10。

M3 与 M2 的区别（DA105 §六已点名）：M2 是「写路径」，已经在 `Table`；M3 是「行体编解码归内核」。回退的 `aa077b36d6`（三个 `encode_*`）当时被判定为「为第二写路径服务」，但 M3 的编码器挂在 `NativeTableStorage` 的唯一写路径上，**不是**第二写路径，不能沿用「已作废」结论。

## 1. M3 口径、14 条清单与阻塞

### 1.1 口径（本批只动「wire body 所有权」）

- **归内核**：行体的字节布局、字段顺序、null/空串区分、UTF-8、i32/i64 大端、`BOOLEAN` 单字节、变长长度前缀。编码与解码各只有一份实现（`code.rs`）。
- **留 Java**：`Schema` / `DBRecord` 公开对象（`DBRecord` 的字段访问、`ProgramDB` 公开面、索引回调和事务/事件/缓存）。这是 §4.1 要求保留的公开面，不是第二份存储语义：Java 只按 `Schema` 列序把字段值搬进 ABI 结构，不再知道字节布局。
- **写路径不动**：仍只有 `gn_table_put` / `gn_table_delete`；没有 `gn_code_*_put/delete`。
- **可回退**：`-Dghidra.db.nativeCodeRowCodec.enabled=false`（默认）时 `rowCodec == null`，代码走回 `DBRecordCodec`，字节不变。

### 1.2 14 条子任务清单（本次会话维护，逐条给证据或阻塞原因）

| # | 子任务 | 状态 | 证据 / 阻塞原因 |
|---|---|---|---|
| M3-1a | `Instructions` 行编解码 + schema 所有权（Rust） | 本批实施 | 计划 §4 Task 1–3 |
| M3-1b | `Instructions` 写路径并入同一 `BufferMgr` 事务 | 本批实施 | 写已在 `gn_table_put`；本批补 undo/redo/rollback 可见性用例（Task 3） |
| M3-2a | `Data` 行编解码 + schema 所有权 | 本批实施 | 同上 |
| M3-2b | `Data` 写路径事务化 | 本批实施 | 同上 |
| M3-3a | `Comments` 行编解码（5×String） | 本批实施 | 同上 |
| M3-3b | `Comments` 写路径 + 注释历史边界 | 本批实施（历史边界留 Java） | `CommentHistory` 属 `LS-2b`，本批只证明注释表本身 |
| M3-4 | `Prototypes`/`ContextTable` 行所有权 + 键分配 | **完成**（DA120） | 行编解码归内核（ABI 34=34）；键分配按裁定留 `Table.getKey()`，用例 + `rowcodec-key-allocation-single`；证据 `evidence/l2-code/20261211-code-m3-4/` |
| M3-5 | 地址键编码所有权（`AddressMapDB` → Rust） | **已取消出片**（DA123 选项 B） | 地址键算术留 Java、§10.1-4 不修订、不建 `gn_mem_key_*`；不计入未完成项 |
| M3-6 | 三路归并下沉（`CodeUnitRecordIterator`） | **完成**（DA126） | 投影（DA125）+ `gn_code_unit_merge_page` 归并消费：三路起始行内核合并、地址行走留 Java；等价用例 + 交叉矩阵复跑绿；证据 `evidence/l2-code/20261211-code-m3-6-merge/` |
| M3-7 | `memoryChanged` 失效契约下沉 | **已收口（降级）**（DA124） | 入口留 Java、同步 AFTER 全量失效定格；不建 subscribe/invalidate ABI；用例 `testMemoryChangedInvalidatesCachedInstruction` 钉住 |
| M3-8 | `Property Map - Lengths` 归属 | **移出本片** | owner 裁决（DA119 §七）：多消费者共享属性表，降级独立切片；**不计入未完成** |
| M3-9 | `CommentHistory` 归属裁定 | **本片不做** | owner 裁决（DA119 §七）：与事务/edit 日志共享同一真相；undo 留 Java |
| M3-10 | 交叉打开矩阵 + 旧工程开/存/重开 | **完成**（DA121） | 3 条腿 5 个比较点全部 `EQUAL=true`；ON `rowCodecDecodes>0`、OFF 为 0、pre-M3 master 为 -1；证据 `evidence/l2-code/20261211-code-m3-10/` |
| M3-11 | 契约 L2 条款与 ABI 补全 | **完成**（DA120） | 契约 §10.2.1 落地状态 + §10.2 范围修订；`check-header-exports.ps1` 216=216 PASS |

> 阻塞项只登记，不绕过。M3-5 已由 DA123 裁决取消出片；M3-7 按 DA124 收口；M3-6 已按 DA126 完成，14 条全部收口；
> M3-8 已移出本片、M3-9 本片不做（DA119 §七）。

## 2. 不变量（任何任务都不得破坏）

1. **ABI 只追加**：`gn_code_*` 现有 24 个导出一字不改，新导出追加在函数区末尾；`verify-code-m1.ps1` 的 `abi-append-only` 与 `header-export-count` 必须 PASS。
2. **写路径唯一**：`gn_code_*_put/delete` 计数仍必须为 0（`code-no-write-exports`）；`NativeCodeAdapter` 不得长出写方法。
3. **默认关闭**：`ghidra.db.nativeCodeRowCodec.enabled` 默认 `false`；关闭时 `NativeTableStorage` 调用 `DBRecordCodec`，行为与当前逐字节相同。
4. **字节等价是门禁**：内核 `encode_*` 的输出必须与 `DBRecord.write`（经 `DBRecordCodec.encode`）逐字节相同；覆盖 null / 空串 / UTF-8 / 边界整数。
5. **回滚可读是门禁**：`endTransaction(false)`、`undo()`、`redo()` 三个边界之后，`Table.getRecord` 与 `NativeCodeView` 读回的行内容一致且不抛 `ClosedException`。
6. **无页/记录缓存**：新代码只做单条编解码，不缓存页、不持有游标。

## 3. 文件结构

| 文件 | 责任 | 改动 |
|---|---|---|
| `native/ghidra-native/src/db/code.rs` | 行体编码/解码的**唯一**实现 + 单测 | 新增 `encode_instruction` / `encode_data` / `encode_comment` / `comment_body_len` |
| `native/ghidra-native/src/db/ffi_code.rs` | 三个 encode 导出 + 三个 decode 导出 | 追加，放在现有导出之后 |
| `native/ghidra-native/include/ghidra_native_db.h` | C ABI 声明 + `gn_code_comment_fields` 结构 | 追加在 code 小节末尾 |
| `Ghidra/Framework/DB/src/main/java/db/NativeCodeRowCodec.java` | schema 匹配、字段↔ABI 搬运、计数器 | 新建 |
| `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java` | 唯一编码点/四个解码点接入 | 小改 + `Loader` 绑定 6 个 MethodHandle |
| `Ghidra/Framework/DB/src/test/java/db/NativeCodeRowCodecTest.java` | 字节等价、e2e、回滚/undo/redo、路径计数 | 新建 |
| `docs/programdb/tools/verify-code-m1.ps1` | 新增 2 项静态门禁 | 追加检查 11/12 |
| `docs/programdb/tools/native-code.init.gradle` | 验收时打开 row codec 开关 | 追加一行 systemProperty |
| `docs/programdb/evidence/l2-code/20261211-code-m3-rowcodec/` | 本批证据 | 新建目录 |

---

## 4. 任务（每步先红后绿，独立提交）

### Task 1: Rust 行编码器 + golden 单测

**Files:**
- Modify: `native/ghidra-native/src/db/code.rs`
- Test: 同文件 `mod tests`

- [ ] **Step 1: 写失败测试（先红）**

在 `code.rs` 的 `mod tests` 末尾追加：

```rust
    // Captured from Java `db.DBRecord.write` for the same schema (see
    // NativeCodeViewTest fixtures); these pin the encoder to the Java bytes.
    const INST_BODY: &str = "0000002a40";
    const INST_BODY_NEG: &str = "ffffffff80";
    const DATA_BODY: &str = "0000000000001234";
    const DATA_BODY_NEG: &str = "ffffffffffffffff";

    #[test]
    fn instruction_encodes_exact_java_bytes() {
        let mut out = [0u8; 5];
        assert_eq!(encode_instruction(42, 0x40, &mut out), Ok(5));
        assert_eq!(out.to_vec(), hex(INST_BODY));
        assert_eq!(encode_instruction(-1, 0x80, &mut out), Ok(5));
        assert_eq!(out.to_vec(), hex(INST_BODY_NEG));
        let mut small = [0u8; 4];
        assert!(encode_instruction(1, 0, &mut small).is_err());
    }

    #[test]
    fn data_encodes_exact_java_bytes() {
        let mut out = [0u8; 8];
        assert_eq!(encode_data(0x1234, &mut out), Ok(8));
        assert_eq!(out.to_vec(), hex(DATA_BODY));
        assert_eq!(encode_data(-1, &mut out), Ok(8));
        assert_eq!(out.to_vec(), hex(DATA_BODY_NEG));
        let mut small = [0u8; 7];
        assert!(encode_data(1, &mut small).is_err());
    }

    #[test]
    fn comment_encodes_the_decoded_golden_back() {
        let src = CommentBody {
            eol: None,
            pre: Some(&[]),
            post: Some("\u{4e2d}".as_bytes()),
            plate: Some(&b"a"[..]),
            repeatable: None,
        };
        let mut out = vec![0u8; comment_body_len(&src).unwrap()];
        assert_eq!(encode_comment(&src, &mut out), Ok(out.len()));
        assert_eq!(out, hex(COMMENT_BODY));
    }

    #[test]
    fn comment_encoding_rejects_a_short_buffer() {
        let src = CommentBody {
            eol: Some(b"x"),
            pre: None,
            post: None,
            plate: None,
            repeatable: None,
        };
        let mut out = vec![0u8; comment_body_len(&src).unwrap() - 1];
        assert!(encode_comment(&src, &mut out).is_err());
    }
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cargo test --offline -p ghidra-native code::`
Expected: 编译错误 `cannot find function encode_instruction` 等。

- [ ] **Step 3: 最小实现**

在 `code.rs` 的 `decode_context` 之后追加：

```rust
pub(crate) fn encode_instruction(
    proto: i32,
    flags: u8,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    if out.len() < 5 {
        return Err(ProjectError::Malformed("instruction.out"));
    }
    out[..4].copy_from_slice(&proto.to_be_bytes());
    out[4] = flags;
    Ok(5)
}

pub(crate) fn encode_data(datatype: i64, out: &mut [u8]) -> Result<usize, ProjectError> {
    if out.len() < 8 {
        return Err(ProjectError::Malformed("data.out"));
    }
    out[..8].copy_from_slice(&datatype.to_be_bytes());
    Ok(8)
}

/// Field values for one `Comments` row; `None` is a null column, `Some(&[])`
/// is an empty string. The wire format is the inverse of `decode_comment`.
pub(crate) struct CommentBody<'a> {
    pub eol: Option<&'a [u8]>,
    pub pre: Option<&'a [u8]>,
    pub post: Option<&'a [u8]>,
    pub plate: Option<&'a [u8]>,
    pub repeatable: Option<&'a [u8]>,
}

pub(crate) fn comment_body_len(fields: &CommentBody<'_>) -> Result<usize, ProjectError> {
    let mut total = 0usize;
    for blob in [
        fields.eol,
        fields.pre,
        fields.post,
        fields.plate,
        fields.repeatable,
    ] {
        total += 4;
        if let Some(bytes) = blob {
            i32::try_from(bytes.len()).map_err(|_| ProjectError::Malformed("comment.len"))?;
            total += bytes.len();
        }
    }
    Ok(total)
}

pub(crate) fn encode_comment(
    fields: &CommentBody<'_>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = comment_body_len(fields)?;
    if out.len() < need {
        return Err(ProjectError::Malformed("comment.out"));
    }
    let mut at = 0usize;
    for blob in [
        fields.eol,
        fields.pre,
        fields.post,
        fields.plate,
        fields.repeatable,
    ] {
        match blob {
            None => {
                out[at..at + 4].copy_from_slice(&(-1i32).to_be_bytes());
                at += 4;
            }
            Some(bytes) => {
                out[at..at + 4].copy_from_slice(&(bytes.len() as i32).to_be_bytes());
                at += 4;
                out[at..at + bytes.len()].copy_from_slice(bytes);
                at += bytes.len();
            }
        }
    }
    Ok(at)
}
```

- [ ] **Step 4: 跑测试确认通过**

Run: `cargo test --offline -p ghidra-native code::`
Expected: 全部 `ok`（含既有 decode 用例）。

- [ ] **Step 5: 提交**

```bash
git add native/ghidra-native/src/db/code.rs
git commit -m "code(M3): 三主表行编码器与 Java 字节 golden（Task 1）"
```

### Task 2: C ABI 编码/解码导出（只追加）

**Files:**
- Modify: `native/ghidra-native/include/ghidra_native_db.h`
- Modify: `native/ghidra-native/src/db/ffi_code.rs`

- [ ] **Step 1: 先写头声明（红：Rust 侧缺失，`header-export-count` 会不等）**

在头文件 code 小节末尾（`gn_code_context_iter_next` 之后）追加：

```c
/* LS-2 code-M3: row-body codec. The body layout is owned by the kernel; Java
 * only carries field values. Encode writes the same bytes as
 * `DBRecord.write` (big-endian; STRING/BINARY = i32 len (-1 null) | bytes). */
typedef struct gn_code_comment_fields {
    int32_t eol_off, eol_len;
    int32_t pre_off, pre_len;
    int32_t post_off, post_len;
    int32_t plate_off, plate_len;
    int32_t repeat_off, repeat_len;
} gn_code_comment_fields;

GN_API int32_t gn_code_inst_encode(int32_t proto_id, uint8_t flags,
                                   uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_data_encode(int64_t datatype_id,
                                   uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_comment_encode(const uint8_t *eol, int32_t eol_len,
                                      const uint8_t *pre, int32_t pre_len,
                                      const uint8_t *post, int32_t post_len,
                                      const uint8_t *plate, int32_t plate_len,
                                      const uint8_t *repeatable, int32_t repeatable_len,
                                      uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_inst_decode(const uint8_t *body, int32_t body_len,
                                   int32_t *out_proto_id, uint8_t *out_flags);
GN_API int32_t gn_code_data_decode(const uint8_t *body, int32_t body_len,
                                   int64_t *out_datatype_id);
GN_API int32_t gn_code_comment_decode(const uint8_t *body, int32_t body_len,
                                      gn_code_comment_fields *out);
```

Run: `powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-code-m1.ps1`
Expected: `FAIL header-export-count`（声明 30 / 导出 24）。

- [ ] **Step 2: Rust 侧实现**

在 `ffi_code.rs` 的 `GnCodeContext` 定义后追加结构体，并在文件末尾追加导出：

```rust
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnCodeCommentFields {
    pub eol_off: i32,
    pub eol_len: i32,
    pub pre_off: i32,
    pub pre_len: i32,
    pub post_off: i32,
    pub post_len: i32,
    pub plate_off: i32,
    pub plate_len: i32,
    pub repeat_off: i32,
    pub repeat_len: i32,
}

/// A `(ptr, len)` argument; `len < 0` means null, `len == 0` means empty.
fn blob_arg<'a>(ptr: *const u8, len: i32, what: &'static str) -> Result<Option<&'a [u8]>, i32> {
    if len < 0 {
        return Ok(None);
    }
    if len == 0 {
        return Ok(Some(&[]));
    }
    if ptr.is_null() {
        return Err(illegal(what));
    }
    Ok(Some(unsafe { std::slice::from_raw_parts(ptr, len as usize) }))
}

fn body_arg<'a>(body: *const u8, body_len: i32) -> Result<&'a [u8], i32> {
    if body_len < 0 {
        return Err(illegal("negative body length"));
    }
    if body_len == 0 {
        return Ok(&[]);
    }
    if body.is_null() {
        return Err(illegal("null body"));
    }
    Ok(unsafe { std::slice::from_raw_parts(body, body_len as usize) })
}

fn malformed_body(table: &'static str, error: code::ProjectError) -> i32 {
    let detail = match error {
        code::ProjectError::Malformed(what) => what,
    };
    set_err(&format!("code {table}: malformed body ({detail})"), GN_E_FAILURE);
    GN_E_FAILURE
}

#[no_mangle]
pub extern "C" fn gn_code_inst_encode(
    proto_id: i32,
    flags: u8,
    out: *mut u8,
    out_cap: i32,
    out_used: *mut i32,
) -> i32 {
    ffi_body!({
        let dst = match out_slice(out, out_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let mut body = [0u8; 5];
        let n = match code::encode_instruction(proto_id, flags, &mut body) {
            Ok(n) => n,
            Err(error) => return malformed_body("Instructions", error),
        };
        if n > dst.len() {
            set_err("code Instructions: output buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        dst[..n].copy_from_slice(&body[..n]);
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_data_encode(
    datatype_id: i64,
    out: *mut u8,
    out_cap: i32,
    out_used: *mut i32,
) -> i32 {
    ffi_body!({
        let dst = match out_slice(out, out_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let mut body = [0u8; 8];
        let n = match code::encode_data(datatype_id, &mut body) {
            Ok(n) => n,
            Err(error) => return malformed_body("Data", error),
        };
        if n > dst.len() {
            set_err("code Data: output buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        dst[..n].copy_from_slice(&body[..n]);
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_comment_encode(
    eol: *const u8,
    eol_len: i32,
    pre: *const u8,
    pre_len: i32,
    post: *const u8,
    post_len: i32,
    plate: *const u8,
    plate_len: i32,
    repeatable: *const u8,
    repeatable_len: i32,
    out: *mut u8,
    out_cap: i32,
    out_used: *mut i32,
) -> i32 {
    ffi_body!({
        let dst = match out_slice(out, out_cap) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let used = match require_out(out_used) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let fields = code::CommentBody {
            eol: match blob_arg(eol, eol_len, "null EOL bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            pre: match blob_arg(pre, pre_len, "null Pre bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            post: match blob_arg(post, post_len, "null Post bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            plate: match blob_arg(plate, plate_len, "null Plate bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
            repeatable: match blob_arg(repeatable, repeatable_len, "null Repeatable bytes") {
                Ok(value) => value,
                Err(code) => return code,
            },
        };
        let need = match code::comment_body_len(&fields) {
            Ok(n) => n,
            Err(error) => return malformed_body("Comments", error),
        };
        if need > dst.len() {
            set_err("code Comments: output buffer is too small", GN_E_BUFFER_TOO_SMALL);
            return GN_E_BUFFER_TOO_SMALL;
        }
        let n = match code::encode_comment(&fields, dst) {
            Ok(n) => n,
            Err(error) => return malformed_body("Comments", error),
        };
        unsafe { *used = n as i32 };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_inst_decode(
    body: *const u8,
    body_len: i32,
    out_proto_id: *mut i32,
    out_flags: *mut u8,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let proto = match require_out(out_proto_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let flags = match require_out(out_flags) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let (proto_id, flag) = match code::decode_instruction(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Instructions", error),
        };
        unsafe {
            *proto = proto_id;
            *flags = flag;
        }
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_data_decode(
    body: *const u8,
    body_len: i32,
    out_datatype_id: *mut i64,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let out = match require_out(out_datatype_id) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let datatype = match code::decode_data(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Data", error),
        };
        unsafe { *out = datatype };
        GN_OK
    })
}

#[no_mangle]
pub extern "C" fn gn_code_comment_decode(
    body: *const u8,
    body_len: i32,
    out: *mut GnCodeCommentFields,
) -> i32 {
    ffi_body!({
        let src = match body_arg(body, body_len) {
            Ok(slice) => slice,
            Err(code) => return code,
        };
        let out = match require_out(out) {
            Ok(pointer) => pointer,
            Err(code) => return code,
        };
        let fields = match code::decode_comment(src) {
            Ok(value) => value,
            Err(error) => return malformed_body("Comments", error),
        };
        let (eol_off, eol_len) = blob_slice(src, fields.eol);
        let (pre_off, pre_len) = blob_slice(src, fields.pre);
        let (post_off, post_len) = blob_slice(src, fields.post);
        let (plate_off, plate_len) = blob_slice(src, fields.plate);
        let (repeat_off, repeat_len) = blob_slice(src, fields.repeatable);
        unsafe {
            *out = GnCodeCommentFields {
                eol_off,
                eol_len,
                pre_off,
                pre_len,
                post_off,
                post_len,
                plate_off,
                plate_len,
                repeat_off,
                repeat_len,
            };
        }
        GN_OK
    })
}

/// `(offset, len)` of a blob inside `body`; null -> `(0, -1)`.
fn blob_slice(body: &[u8], blob: Option<&[u8]>) -> (i32, i32) {
    match blob {
        None => (0, -1),
        Some(bytes) => {
            let start = bytes.as_ptr() as usize - body.as_ptr() as usize;
            (start as i32, bytes.len() as i32)
        }
    }
}
```

- [ ] **Step 3: 编译 + 门禁**

Run: `cargo test --offline -p ghidra-native` → 全绿。
Run: `powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-code-m1.ps1`
Expected: `PASS header-export-count: 30 declarations = 30 exports`，其余 PASS。

- [ ] **Step 4: 提交**

```bash
git add native/ghidra-native/include/ghidra_native_db.h native/ghidra-native/src/db/ffi_code.rs
git commit -m "code(M3): 行编解码 C ABI 追加六个导出（Task 2）"
```

### Task 3: Java `NativeCodeRowCodec` + `NativeTableStorage` 接线 + 门禁用例

**Files:**
- Create: `Ghidra/Framework/DB/src/main/java/db/NativeCodeRowCodec.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java`
- Test: `Ghidra/Framework/DB/src/test/java/db/NativeCodeRowCodecTest.java`

- [ ] **Step 1: 写失败测试（先红）**

新建 `NativeCodeRowCodecTest.java`，直接比较「Java 编码」与「内核编码」，再跑 e2e 与回滚/undo/redo：

```java
package db;

import static org.junit.Assert.*;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.*;

import generic.test.AbstractGenericTest;
import ghidra.util.exception.ClosedException;

public class NativeCodeRowCodecTest extends AbstractGenericTest {

	private static final String CODEC_SWITCH = "ghidra.db.nativeCodeRowCodec.enabled";
	private static final String CODE_SWITCH = "ghidra.db.nativeCode.enabled";
	private static final String REQUIRE_NATIVE_PROP = "ghidra.db.nativeCode.requireNative";

	private static final Schema INST_SCHEMA = new Schema(1, "Address",
		new Field[] { IntField.INSTANCE, ByteField.INSTANCE },
		new String[] { "Proto ID", "Flags" });
	private static final Schema DATA_SCHEMA = new Schema(0, "Address",
		new Field[] { LongField.INSTANCE }, new String[] { "Data Type ID" });
	private static final Schema COMMENTS_SCHEMA = new Schema(1, "Address",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, StringField.INSTANCE,
			StringField.INSTANCE, StringField.INSTANCE },
		new String[] { "EOL", "Pre", "Post", "Plate", "Repeatable" });

	private String oldCodec;
	private String oldCode;

	@Before
	public void enableCodec() {
		oldCodec = System.getProperty(CODEC_SWITCH);
		oldCode = System.getProperty(CODE_SWITCH);
		System.setProperty(CODEC_SWITCH, "true");
	}

	@After
	public void restore() {
		restore(CODEC_SWITCH, oldCodec);
		restore(CODE_SWITCH, oldCode);
	}

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	private static void requireNative() {
		if (!NativeCodeView.isRequested()) {
			if (Boolean.getBoolean(REQUIRE_NATIVE_PROP)) {
				fail(CODE_SWITCH + " is off while " + REQUIRE_NATIVE_PROP + " is set");
			}
			Assume.assumeTrue("native code layer unavailable", false);
		}
	}

	/** Java body is the authority; the kernel encoder must reproduce it. */
	private static void assertSameBody(Schema schema, DBRecord record) throws Exception {
		byte[] javaBody = DBRecordCodec.encode(schema, record);
		NativeCodeRowCodec codec = NativeCodeRowCodec.forSchema(schema);
		assertNotNull("schema must select the kernel codec", codec);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = arena.allocate(javaBody.length);
			int n = codec.encode(NativeTableStorage.loaderForTest(), record, out);
			assertEquals(javaBody.length, n);
			assertArrayEquals(javaBody, out.toArray(ValueLayout.JAVA_BYTE));
		}
	}

	@Test
	public void instructionKernelBodyEqualsJavaBody() throws Exception {
		requireNative();
		for (int proto : new int[] { 0, 1, -1, Integer.MAX_VALUE, Integer.MIN_VALUE }) {
			for (byte flags : new byte[] { 0, 1, 0x40, 0x7f, (byte) 0x80, (byte) 0xff }) {
				DBRecord r = INST_SCHEMA.createRecord(0x1000);
				r.setIntValue(0, proto);
				r.setByteValue(1, flags);
				assertSameBody(INST_SCHEMA, r);
			}
		}
	}

	@Test
	public void dataKernelBodyEqualsJavaBody() throws Exception {
		requireNative();
		for (long id : new long[] { 0, 1, -1, Long.MAX_VALUE, Long.MIN_VALUE }) {
			DBRecord r = DATA_SCHEMA.createRecord(0x2000);
			r.setLongValue(0, id);
			assertSameBody(DATA_SCHEMA, r);
		}
	}

	@Test
	public void commentKernelBodyEqualsJavaBody() throws Exception {
		requireNative();
		String[] values = { null, "", "hello", "\u4e2d\u6587", "a".repeat(4000) };
		for (String eol : values) {
			for (String pre : values) {
				DBRecord r = COMMENTS_SCHEMA.createRecord(0x3000);
				setStringOrNull(r, 0, eol);
				setStringOrNull(r, 1, pre);
				setStringOrNull(r, 2, "post");
				setStringOrNull(r, 3, null);
				setStringOrNull(r, 4, "");
				assertSameBody(COMMENTS_SCHEMA, r);
			}
		}
	}

	private static void setStringOrNull(DBRecord r, int col, String value) {
		if (value == null) {
			r.setNull(col);
		}
		else {
			r.setString(col, value);
		}
	}
}
```

> 注：`DBRecord` 没有 `setStringOrNull`，测试里用私有静态方法 `setStringOrNull` 包装 `setNull` / `setString`（上面已给）。`DBRecordCodec.encode`、`NativeTableStorage.loaderForTest()` 与 `NativeCodeRowCodec` 同包，测试可访问。

Run: `.\gradlew --console=plain --offline :DB:test -I docs\programdb\tools\native-code.init.gradle --tests db.NativeCodeRowCodecTest`
Expected: 编译失败（`NativeCodeRowCodec` / `loaderForTest` 不存在）。

- [ ] **Step 2: 实现 `NativeCodeRowCodec`**

```java
package db;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

/**
 * LS-2 code-M3: the kernel owns the wire body of the three main code tables.
 * <p>
 * This class is the only place where the Java shell turns a {@link DBRecord}
 * into the ABI field tuple and back. It deliberately holds no byte-layout
 * knowledge: the encoder/decoder pair lives in {@code db/code.rs} and is
 * reached through {@code gn_code_*_encode/decode}. The public {@link Schema}
 * and {@link DBRecord} stay in Java because they are part of the DB API.
 * <p>
 * Selection is per table and all-or-nothing: a schema that is not one of the
 * three exact shapes keeps the Java {@link DBRecordCodec}. The feature switch
 * defaults off, so the shell behaviour is unchanged unless enabled.
 */
final class NativeCodeRowCodec {

	enum Kind {
		INSTRUCTION, DATA, COMMENT
	}

	private static final String ENABLED_PROP = "ghidra.db.nativeCodeRowCodec.enabled";

	/** Path evidence: kernel bodies produced / consumed. */
	private static long encodes;
	private static long decodes;

	private static final ThreadLocal<Scratch> SCRATCH = ThreadLocal.withInitial(Scratch::new);

	private final Kind kind;
	private final Schema schema;

	private NativeCodeRowCodec(Kind kind, Schema schema) {
		this.kind = kind;
		this.schema = schema;
	}

	static boolean isEnabled() {
		return Boolean.parseBoolean(System.getProperty(ENABLED_PROP, "false"));
	}

	/**
	 * Match one of the three exact code schemas; null keeps the Java codec.
	 * Sparse or unknown schemas never select the kernel.
	 */
	static NativeCodeRowCodec forSchema(Schema schema) {
		if (!isEnabled() || schema == null || schema.hasSparseColumns()) {
			return null;
		}
		Field[] fields = schema.getFields();
		String[] names = schema.getFieldNames();
		if (fields.length == 2 && "Address".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.INT_TYPE &&
			fields[1].getFieldType() == Field.BYTE_TYPE &&
			"Proto ID".equals(names[0]) && "Flags".equals(names[1])) {
			return new NativeCodeRowCodec(Kind.INSTRUCTION, schema);
		}
		if (fields.length == 1 && "Address".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.LONG_TYPE &&
			"Data Type ID".equals(names[0])) {
			return new NativeCodeRowCodec(Kind.DATA, schema);
		}
		if (fields.length == 5 && "Address".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.STRING_TYPE &&
			fields[1].getFieldType() == Field.STRING_TYPE &&
			fields[2].getFieldType() == Field.STRING_TYPE &&
			fields[3].getFieldType() == Field.STRING_TYPE &&
			fields[4].getFieldType() == Field.STRING_TYPE &&
			"EOL".equals(names[0]) && "Pre".equals(names[1]) && "Post".equals(names[2]) &&
			"Plate".equals(names[3]) && "Repeatable".equals(names[4])) {
			return new NativeCodeRowCodec(Kind.COMMENT, schema);
		}
		return null;
	}

	static long encodes() { return encodes; }

	static long decodes() { return decodes; }

	static void resetCountersForTest() {
		encodes = 0;
		decodes = 0;
	}

	int encode(NativeTableStorage.Loader lib, DBRecord record, MemorySegment out)
			throws IOException {
		if (!record.hasSameSchema(schema)) {
			throw new IOException("native row codec: record schema mismatch");
		}
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			rc = switch (kind) {
				case INSTRUCTION -> (int) lib.codeInstEncodeH.invokeExact(
					record.getIntValue(0), record.getByteValue(1), out,
					(int) out.byteSize(), scratch.used);
				case DATA -> (int) lib.codeDataEncodeH.invokeExact(
					record.getLongValue(0), out, (int) out.byteSize(), scratch.used);
				case COMMENT -> encodeComment(lib, record, out, scratch);
			};
		}
		catch (Throwable t) {
			throw NativeTableStorage.abiFailure("gn_code_*_encode", t);
		}
		NativeTableStorage.check(lib, rc, "gn_code_*_encode");
		int n = scratch.used.get(ValueLayout.JAVA_INT, 0);
		if (n != out.byteSize()) {
			throw new IOException("native row codec wrote " + n + " bytes, expected " +
				out.byteSize());
		}
		++encodes;
		return n;
	}

	private int encodeComment(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, Scratch scratch) throws Throwable {
		byte[][] blobs = new byte[5][];
		for (int i = 0; i < 5; i++) {
			String value = record.getString(i);
			blobs[i] = value == null ? null : value.getBytes(StandardCharsets.UTF_8);
		}
		return (int) lib.codeCommentEncodeH.invokeExact(
			blob(blobs[0]), (int) len(blobs[0]),
			blob(blobs[1]), (int) len(blobs[1]),
			blob(blobs[2]), (int) len(blobs[2]),
			blob(blobs[3]), (int) len(blobs[3]),
			blob(blobs[4]), (int) len(blobs[4]),
			out, (int) out.byteSize(), scratch.used);
	}

	private static MemorySegment blob(byte[] value) {
		return value == null ? MemorySegment.NULL : MemorySegment.ofArray(value);
	}

	private static long len(byte[] value) {
		return value == null ? -1 : value.length;
	}

	DBRecord decode(NativeTableStorage.Loader lib, long key, MemorySegment body,
			int offset, int length) throws IOException {
		MemorySegment slice = body.asSlice(offset, length);
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			rc = switch (kind) {
				case INSTRUCTION -> (int) lib.codeInstDecodeH.invokeExact(
					slice, length, scratch.first, scratch.second);
				case DATA -> (int) lib.codeDataDecodeH.invokeExact(slice, length, scratch.first);
				case COMMENT -> (int) lib.codeCommentDecodeH.invokeExact(slice, length, scratch.fields);
			};
		}
		catch (Throwable t) {
			throw NativeTableStorage.abiFailure("gn_code_*_decode", t);
		}
		NativeTableStorage.check(lib, rc, "gn_code_*_decode");
		DBRecord record = schema.createRecord(key);
		switch (kind) {
			case INSTRUCTION -> {
				record.setIntValue(0, scratch.first.get(ValueLayout.JAVA_INT, 0));
				record.setByteValue(1, scratch.second.get(ValueLayout.JAVA_BYTE, 0));
			}
			case DATA -> record.setLongValue(0, scratch.first.get(ValueLayout.JAVA_LONG, 0));
			case COMMENT -> {
				for (int col = 0; col < 5; col++) {
					int off = scratch.fields.getAtIndex(ValueLayout.JAVA_INT, col * 2);
					int len = scratch.fields.getAtIndex(ValueLayout.JAVA_INT, col * 2 + 1);
					if (len < 0) {
						record.setNull(col);
					}
					else {
						byte[] bytes = slice.asSlice(off, len).toArray(ValueLayout.JAVA_BYTE);
						record.setString(col, new String(bytes, StandardCharsets.UTF_8));
					}
				}
			}
		}
		++decodes;
		return record;
	}

	private static final class Scratch {
		final Arena arena = Arena.ofConfined();
		final MemorySegment used = arena.allocate(ValueLayout.JAVA_INT);
		final MemorySegment first = arena.allocate(8);
		final MemorySegment second = arena.allocate(1);
		final MemorySegment fields = arena.allocate(40);
	}
}
```

- [ ] **Step 3: `NativeTableStorage` 接线**

1) `Loader` 从 `private` 改为包级可见，并追加 6 个 MethodHandle 与绑定（`Loader` 构造函数末尾）：

```java
		final MethodHandle codeInstEncodeH;
		final MethodHandle codeDataEncodeH;
		final MethodHandle codeCommentEncodeH;
		final MethodHandle codeInstDecodeH;
		final MethodHandle codeDataDecodeH;
		final MethodHandle codeCommentDecodeH;
```

```java
			this.codeInstEncodeH = bind(lib, "gn_code_inst_encode",
				FunctionDescriptor.of(i32, i32, u8, ptr, i32, ptr));
			this.codeDataEncodeH = bind(lib, "gn_code_data_encode",
				FunctionDescriptor.of(i32, i64, ptr, i32, ptr));
			this.codeCommentEncodeH = bind(lib, "gn_code_comment_encode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, i32, ptr, i32, ptr, i32, ptr, i32,
					ptr, i32, ptr));
			this.codeInstDecodeH = bind(lib, "gn_code_inst_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, ptr));
			this.codeDataDecodeH = bind(lib, "gn_code_data_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.codeCommentDecodeH = bind(lib, "gn_code_comment_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
```

2) 字段与构造：

```java
	private final NativeCodeRowCodec rowCodec;
```

```java
		this.rowCodec = NativeCodeRowCodec.forSchema(schema);
```

3) `put` 的编码点（`NativeTableStorage.java:1150-1153`）：

```java
		if (bodyLength > 0) {
			in = scratch.dataAtLeast(bodyLength);
			if (rowCodec != null) {
				int encoded = rowCodec.encode(lib, record, in);
				if (encoded != bodyLength) {
					throw new IOException("native row codec wrote " + encoded +
						" bytes, schema says " + bodyLength);
				}
			}
			else {
				DBRecordCodec.encode(schema, record, in, bodyLength);
			}
		}
```

4) 新增解码入口，并把四个 `DBRecordCodec.decode(` 调用点替换为它：

```java
	/**
	 * Decode one body with the kernel codec when this table selected it, or with
	 * the Java baseline otherwise. This is the only decode dispatch: there is no
	 * per-record fallback.
	 */
	private DBRecord decodeBody(long key, MemorySegment body, int offset, int length)
			throws IOException {
		if (rowCodec != null) {
			return rowCodec.decode(lib, key, body, offset, length);
		}
		return DBRecordCodec.decode(schema, key, body, offset, length);
	}
```

调用点：
- `:888` → `return decodeBody(key, out, 0, length);`
- `:979` → `return decodeBody(key, body, 0, (int) length);`
- `:1073` → `return decodeBody(key, page, 12, bodyLength);`
- `:2608` → `return storage.decodeBody(pageKeys[position], pageBytesSegment,
  pageBodyOffsets[position], pageBodyLengths[position]);`

> 最后一处 `pageBytes` 是 `byte[]`，改用类内已缓存的 `pageBytesSegment`（`MemorySegment.ofArray(pageBytes)`），避免每次解码新建视图；若该字段为空则先赋值。若 `pageBytesSegment` 尚未随 `pageBytes` 一起维护，则在赋值 `pageBytes` 的三处同步赋值。

5) 两个包级测试钩子（放在 `openWithHandleForTest` 附近）：

```java
	static NativeTableStorage.Loader loaderForTest() {
		return loader;
	}
```

并把 `private static final class Loader` 改为 `static final class Loader`；`private static void check(` 与 `private static RuntimeException abiFailure(` 改为包级（`static`），供 codec 使用。

- [ ] **Step 4: 跑测试（绿）**

Run: `.\gradlew --console=plain --offline :DB:test -I docs\programdb\tools\native-code.init.gradle --tests db.NativeCodeRowCodecTest`
Expected: 3/3 PASS，且 `NativeCodeRowCodec.encodes() > 0`（测试内断言可加）。

- [ ] **Step 5: 追加 e2e + 回滚/undo/redo 用例（仍先红后绿）**

在同一个测试类追加（复用 `NativeCodeViewTest` 的表创建方式）：

```java
	@Test
	public void rollbackUndoRedoKeepRowsReadableThroughTheKernelCodec() throws Exception {
		requireNative();
		NativeCodeRowCodec.resetCountersForTest();
		try (DBHandle db = new DBHandle(1024, 4 * 1024 * 1024)) {
			long tx = db.startTransaction();
			Table inst = db.createTable("Instructions", INST_SCHEMA);
			putInst(inst, 0x1000, 7, (byte) 1);
			db.endTransaction(tx, true);
			assertEquals(7, inst.getRecord(0x1000).getIntValue(0));

			// rollback
			tx = db.startTransaction();
			putInst(inst, 0x1004, 8, (byte) 2);
			inst.deleteRecord(0x1000);
			db.endTransaction(tx, false);
			assertNotNull("committed row survives a rollback", inst.getRecord(0x1000));
			assertNull("rolled-back row is gone", inst.getRecord(0x1004));

			// undo / redo
			tx = db.startTransaction();
			putInst(inst, 0x1008, 9, (byte) 3);
			db.endTransaction(tx, true);
			db.undo();
			assertNull("undo removes the row", inst.getRecord(0x1008));
			db.redo();
			assertNotNull("redo restores the row", inst.getRecord(0x1008));
			assertEquals(9, inst.getRecord(0x1008).getIntValue(0));
			assertTrue("decodes went through the kernel", NativeCodeRowCodec.decodes() > 0);
		}
	}

	private static void putInst(Table table, long key, int proto, byte flags) throws Exception {
		DBRecord r = INST_SCHEMA.createRecord(key);
		r.setIntValue(0, proto);
		r.setByteValue(1, flags);
		table.putRecord(r);
	}
```

Run 同上。Expected: PASS；若 `db.undo()` 后 `inst` 的 native storage 未重选，`resetNativeStorage()` 已在 `reloadTables` 里做，失败即为真实缺陷。

- [ ] **Step 6: 提交**

```bash
git add Ghidra/Framework/DB/src/main/java/db/NativeCodeRowCodec.java \
        Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java \
        Ghidra/Framework/DB/src/test/java/db/NativeCodeRowCodecTest.java
git commit -m "code(M3): 三主表行编解码归内核，Java 只搬运字段（Task 3）"
```

### Task 4: 静态门禁 + 变异体红测

**Files:**
- Modify: `docs/programdb/tools/verify-code-m1.ps1`

- [ ] **Step 1: 追加检查 11/12**

```powershell
# 11. The kernel row codec is the only codec for the three main tables.
#
# `NativeTableStorage.put` must route through `rowCodec.encode` and the Java
# baseline must remain the single fallback. The decode dispatch must be the
# one `decodeBody` helper, so a second decode site can not reappear.
$table = Join-Path $Repo 'Ghidra\Framework\DB\src\main\java\db\NativeTableStorage.java'
$putBody = (Get-Content -Path $table -Raw)
if (($putBody -match 'rowCodec != null\)\s*\{\s*int encoded = rowCodec\.encode\(') -and
    ($putBody -match 'else\s*\{\s*DBRecordCodec\.encode\(')) {
    Pass 'table-put-routes-code-rowcodec'
}
else {
    Fail 'table-put-routes-code-rowcodec' 'rowCodec.encode is not the first branch of put'
}
$javaDecodes = @(Select-String -Path $table -Pattern 'DBRecordCodec\.decode\(')
if ($javaDecodes.Count -eq 1) { Pass 'rowcodec-single-decode-dispatch' }
else { Fail 'rowcodec-single-decode-dispatch' ("{0} Java decode sites" -f $javaDecodes.Count) }

# 12. The kernel codec is reachable only through NativeTableStorage.
$codec = Join-Path $Repo 'Ghidra\Framework\DB\src\main\java\db\NativeCodeRowCodec.java'
$codePkg = Join-Path $Repo 'Ghidra\Framework\SoftwareModeling\src\main\java\ghidra\program\database\code'
$refs = @(Get-ChildItem -Path $codePkg -Filter *.java | Select-String -Pattern 'NativeCodeRowCodec|gn_code_[a-z0-9_]*_(encode|decode)')
if ($refs.Count -eq 0 -and (Test-Path $codec)) { Pass 'rowcodec-single-boundary' }
else { Fail 'rowcodec-single-boundary' ("{0} hit(s)" -f $refs.Count) }
```

Run: `powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-code-m1.ps1`
Expected: `RESULT PASS`，`table-put-routes-code-rowcodec` / `rowcodec-single-decode-dispatch` / `rowcodec-single-boundary` 全 PASS。

- [ ] **Step 2: 变异体红测（每条都必须真变红）**

1. 把 `put` 里的 `rowCodec.encode` 分支删掉 → `table-put-routes-code-rowcodec` FAIL。
2. 在 `NativeTableStorage` 再插一处 `DBRecordCodec.decode(` → `rowcodec-single-decode-dispatch` FAIL。
3. 在 `CodeManager.java` 临时加一行 `// NativeCodeRowCodec` → `rowcodec-single-boundary` FAIL。

每次改完运行脚本，确认 FAIL 行与原因一致，然后 `git checkout --` 还原。

- [ ] **Step 3: 提交**

```bash
git add docs/programdb/tools/verify-code-m1.ps1
git commit -m "code(M3): 门禁钉住唯一行编解码入口（Task 4）"
```

### Task 5: 全量验证、证据与文档

**Files:**
- Modify: `docs/programdb/tools/native-code.init.gradle`
- Modify: `docs/programdb/design/l2-slice-code-design.md`（§3.3 的 M3 行加「行编解码已归内核（DA119）」）
- Modify: `docs/programdb/plans/2026-12-07-ls2-code-m1.md`（§6 清单逐条状态）
- Modify: `docs/programdb/decision-log.md`（新增 DA119）
- Create: `docs/programdb/evidence/l2-code/20261211-code-m3-rowcodec/`

- [ ] **Step 1: 验收开关**

在 `native-code.init.gradle` 的 `t.systemProperty` 段追加：

```groovy
        t.systemProperty 'ghidra.db.nativeCodeRowCodec.enabled', 'true'
```

- [ ] **Step 2: 三套验证**

```powershell
cargo test --offline 2>&1 | Tee-Object -FilePath docs\programdb\evidence\l2-code\20261211-code-m3-rowcodec\cargo-test.log
.\gradlew --console=plain --offline :DB:test -I docs\programdb\tools\native-code.init.gradle
.\gradlew --console=plain --offline :Base:test -I docs\programdb\tools\native-code.init.gradle --tests ghidra.program.database.code.CodeManagerTest --tests ghidra.program.database.code.CodeManager64Test --tests ghidra.program.database.code.ListingTest
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-code-m1.ps1
```

Expected（与 2026-12-11 基线一致）：Rust 557+/0；`:DB:test` 518/0/8；三个 Base 用例 0 failed；门禁 13 项全 PASS。把 JUnit XML 四元组与门禁输出存进证据目录，并写 `RESULT.md`（含 `NativeCodeRowCodec.encodes/decodes` 观测值、OFF/ON 字节等价用例名、回滚/undo/redo 用例名）。

- [ ] **Step 3: 文档更新**

- 设计 §3.3 M3 行：注明「三主表行体编解码已归内核，`Prototypes`/`ContextTable` 与地址键仍待 M3-4/M3-5」。
- 计划 §6 清单：M3-1a/1b/2a/2b/3a/3b 标为完成并指向证据；M3-5 标阻塞/待裁决（DA122）、
  M3-6/7 标阻塞（mem 无交付或计划）；M3-8/9 标待裁决。
- `decision-log.md` 新增 DA119：口径（wire body 所有权，Java 公开 `Schema` 保留）、唯一写路径、回滚门禁、未覆盖项。
- 证据 `RESULT.md` 写「本轮不宣称 M3 完成」：M3-4/5/6/7/8/9/10/11 未完成。

- [ ] **Step 4: 提交**

```bash
git add docs/programdb
git commit -m "docs(code): 记 code-M3 行编解码所有权与阻塞清单（Task 5）"
```

---

## 5. 验收判据（本批）

1. **字节等价**：三个 schema 的 `NativeCodeRowCodec.encode` 输出与 `DBRecordCodec.encode` 逐字节相同（含 null/空串/UTF-8/边界整数/4000 字符）。
2. **解码等价**：ON 写入后 `Table.getRecord`（内核解码）字段与写入值相同；`NativeCodeView` 读回同一行内容相同。
3. **回滚可读**：`endTransaction(false)` 后已提交行仍在、未提交行消失，且不抛 `ClosedException`；`undo()` / `redo()` 同样可读且值正确。
4. **路径证据**：`NativeCodeRowCodec.encodes()/decodes() > 0`，且 `DBRecordCodec` 仍是唯一 Java 兜底（静态门禁计数 1）。
5. **无第二写路径**：`gn_code_*_put/delete` 计数 0；`NativeCodeAdapter` 无写 API。
6. **回归**：`:DB:test`、三个 Base 用例、`cargo test` 与 2026-12-11 基线一致（无新增 failed）。

## 6. Self-Review

- **Spec 覆盖**：M3-1a/1b/2a/2b/3a/3b → Task 1–3；M3-5/6/7 阻塞 → §1.2；M3-8/9 待裁决 → §1.2；M3-4/10/11 → 明确未开始。用户要求的三条门禁（字节等价、回滚可读、路径证据）→ §5。
- **占位扫描**：无 TBD；每个代码步骤给出可直接落地的实现或精确调用点。
- **类型一致性**：`comment_body_len` / `encode_comment` / `CommentBody` / `GnCodeCommentFields` / `NativeCodeRowCodec.Kind` 在各 Task 间一致；Rust 导出名与头声明、Java 绑定名一一对应。
- **已知缺口**：`Prototypes`/`ContextTable` 的解码仍走 Java（M3-4）；地址键仍由 Java `AddressMap` 产出（M3-5，阻塞）。

## 7. 执行偏差（2026-12-11，实现时发现，记录下来避免后来者重踩）

1. **FFM 拒绝堆段参与 downcall**：`MemorySegment.ofArray(byte[])` 不能作为 `gn_code_comment_encode`
   的入参，`pageBytesSegment`（窗口路径）也不能直接进 `gn_code_*_decode`。解决：
   - comment 编码在 `Arena.ofConfined()` 内复制 5 个 blob 后调用；
   - `decodeBody` 检测 `!body.isNative()` 时先拷入线程内本地段再解码。
2. **`Scratch.dataAtLeast(n)` 返回的段可能大于 `n`**：编码 ABI 的容量不能传 `out.byteSize()`，
   必须传精确 `bodyLength`（否则内核写 5 字节、校验按 256 比较）。`encode` 因此接收 `length` 参数。
3. **Kernel 选择是 schema 驱动而非表名驱动**：测试中出现 `table=tmp kind=INSTRUCTION`，
   属同 schema 的临时表，编码仍正确；门禁只钉「唯一入口」，不钉表名。
4. **`ListingTest` 包名**：`ghidra.program.database.code.ListingTest`（不是 `.listing.`）；
   首轮 `--tests` 写错包名但 Gradle 因其它 pattern 命中而仍 SUCCESS，属「过滤器假绿」，
   已改正并用 XML 计数确认 44 条。

# LS-2 code-M3-4（`Prototypes` / `ContextTable` 行所有权与键分配）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 `Prototypes`（`Bytes` binary / `Address` long / `InDelaySlot` boolean）与 `ContextTable`（`Register Context` string）两张表的行体（wire body）编码、解码并入内核 `db/code.rs`，复用 M3 已建立的唯一入口（`NativeTableStorage.put` 的 `rowCodec.encode` 与 `decodeBody`），不新增任何写导出；同时用用例钉住「原型 ID 分配仍由 `Table.getKey()`（最大键 + 1）唯一决定」。

**Architecture:** 与 M3 三主表完全同构：`NativeCodeRowCodec` 增加 `PROTOTYPE` / `CONTEXT` 两个 `Kind`，`forSchema` 按 schema 精确匹配选中；命中的表在唯一编码点走 `gn_code_proto_encode` / `gn_code_context_encode`，在唯一解码分发 `decodeBody` 走 `gn_code_proto_decode` / `gn_code_context_decode`。写仍然只有 `Table.putRecord → putNativeRecord → gn_table_put`。

**Tech Stack:** Rust（`native/ghidra-native`）、C ABI（`ghidra_native_db.h`）、Java FFM（`db.NativeTableStorage`）、JUnit 4（`:DB:test` / `:Base:test`）、PowerShell 静态门禁。

**Spec:** `docs/programdb/design/l2-slice-code-design.md` §3.2/§3.3（M3-4）、`docs/programdb/plans/2026-12-11-ls2-code-m3-rowcodec.md`（M3 口径与不变量）、DA107。

---

## 1. 范围与两条裁定

### 1.1 本批做什么

| 项 | 内容 |
|---|---|
| 行体所有权 | `Prototypes` = `BINARY(i32 len,-1 null) | LONG(8B be) | BOOLEAN(1B)`；`ContextTable` = `STRING(i32 len,-1 null)`。编码/解码各只有一份实现（`code.rs`） |
| 接线 | `NativeCodeRowCodec.forSchema` 增两分支；`NativeTableStorage` 不改结构，唯一编码点/唯一解码分发自动生效 |
| ABI | 只追加 4 个导出：`gn_code_proto_encode/decode`、`gn_code_context_encode/decode`；现有 30 个导出与三个 `gn_code_*_put/delete` 计数 0 不变 |
| 键分配 | **不新增实现**：证明并钉住 `Table.getKey() = tableRecord.getMaxKey() + 1`，`putNativeRecord` 在写后维护 `maxKey`（`Table.java:1344-1355`） |
| 回退 | `-Dghidra.db.nativeCodeRowCodec.enabled=false`（默认）时两表回 `DBRecordCodec`，字节不变 |

### 1.2 裁定：键分配留在 `Table`，不搬进内核

`PrototypeManager.getID`（`PrototypeManager.java:270-309`）用 `protoAdapter.getKey()` 取得新原型 ID，最终落到
`Table.getKey()` → `getMaxKey()` → `tableRecord.getMaxKey()`（`Table.java:829-843`）；native 写路径在
`putNativeRecord` 里用 `result.inserted` / `recKey` 更新 `tableRecord.setMaxKey`（`Table.java:1348-1351`）。
最大键是表记录（`TableRecord`）的一笔账，和 `rootBufferId` / `recordCount` 同属一份真相。

如果在内核再存一份 `maxKey` 来分配键：

1. 就是第二份账目，回滚（`tableRecord` 缓冲区回滚）与内核副本必然分叉；
2. 每次 `getKey()` 都变成一次下行调用，把纯 Java 的读放大成 RPC；
3. 键不是行体，不影响磁盘字节，搬走没有等价性收益。

因此 M3-4 的「键分配」交付物是**用例与门禁**，不是新代码：`getKey` 在开/关行编解码、`endTransaction(false)`、
`undo()`/`redo()` 前后都等于「当前最大键 + 1」，且不存在第二个分配器导出。

---

## 2. 不变量（与 M3 首批一致）

1. ABI 只追加；`verify-code-m1.ps1` 的 `abi-append-only` / `header-export-count` 必须 PASS（追加后 34=34）。
2. `gn_code_*_put/delete` 计数仍为 0；`NativeCodeAdapter` 不长写方法。
3. 开关默认关；关时 `rowCodec == null`，两表回 `DBRecordCodec`。
4. 字节等价是门禁：`NativeCodeRowCodec.encode` 输出与 `DBRecordCodec.encode`（即 `DBRecord.write`）逐字节相同。
5. 回滚可读是门禁：`endTransaction(false)` / `undo()` / `redo()` 后 `Table.getRecord` 可读且值正确。
6. 键分配唯一：`getKey()` = 最大键 + 1；无 `gn_code_*key*` 导出；`Table.getKey` 仍读 `getMaxKey()`。

---

## 3. 文件结构

| 文件 | 责任 | 改动 |
|---|---|---|
| `native/ghidra-native/src/db/code.rs` | 行体编解码唯一实现 + golden 单测 | 新增 `prototype_body_len` / `encode_prototype` / `context_body_len` / `encode_context` |
| `native/ghidra-native/src/db/ffi_code.rs` | 4 个新导出 + 2 个字段结构 | 追加在现有 code 导出之后 |
| `native/ghidra-native/include/ghidra_native_db.h` | C 声明 | 追加在 `gn_code_comment_decode` 之后 |
| `Ghidra/Framework/DB/src/main/java/db/NativeCodeRowCodec.java` | `Kind` 增两值、schema 匹配、字段↔ABI 搬运 | 小改 |
| `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java` | `Loader` 绑定 4 个 MethodHandle | 只追加字段与绑定 |
| `Ghidra/Framework/DB/src/test/java/db/NativeCodeRowCodecTest.java` | 字节等价、e2e、回滚/undo/redo、键分配 | 追加用例 |
| `docs/programdb/tools/verify-code-m1.ps1` | 静态门禁 | 追加两项检查（proto/context 已选 + 键分配唯一） |
| `docs/programdb/evidence/l2-code/20261211-code-m3-4/` | 本批证据 | 新建 |

---

## 4. 任务（每步先红后绿，独立提交）

### Task 1: Rust 行编码器 + golden 单测

**Files:**
- Modify: `native/ghidra-native/src/db/code.rs`

- [ ] **Step 1: 写失败测试（先红）**

在 `mod tests` 末尾追加（golden 常量 `PROTO_BODY` / `PROTO_NULL_BODY` / `CONTEXT_*` 已在 M1 由 Java 输出采得）：

```rust
    #[test]
    fn prototype_encodes_real_java_bytes() {
        let mut out = [0u8; 15];
        assert_eq!(encode_prototype(Some(&[0xDE, 0xAD]), 0x1000, true, &mut out), Ok(15));
        assert_eq!(out.to_vec(), hex(PROTO_BODY));
        assert_eq!(
            encode_prototype(None, 0, false, &mut out),
            Ok(13)
        );
        assert_eq!(out[..13].to_vec(), hex(PROTO_NULL_BODY));
        let mut small = [0u8; 14];
        assert!(encode_prototype(Some(&[0xDE, 0xAD]), 0, false, &mut small).is_err());
    }

    #[test]
    fn context_encodes_real_java_bytes() {
        let mut out = [0u8; 7];
        assert_eq!(encode_context(Some(b"abc"), &mut out), Ok(7));
        assert_eq!(out.to_vec(), hex(CONTEXT_TEXT_BODY));
        assert_eq!(encode_context(None, &mut out), Ok(4));
        assert_eq!(out[..4].to_vec(), hex(CONTEXT_NULL_BODY));
        assert_eq!(encode_context(Some(&[]), &mut out), Ok(4));
        assert_eq!(out[..4].to_vec(), hex(CONTEXT_EMPTY_BODY));
        assert_eq!(encode_context(Some("\u{4e2d}".as_bytes()), &mut out), Ok(7));
        assert_eq!(out.to_vec(), hex(CONTEXT_UTF8_BODY));
        let mut small = [0u8; 6];
        assert!(encode_context(Some(b"abc"), &mut small).is_err());
    }
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cargo test --offline code::`（cwd `native/ghidra-native`）
Expected: 编译错误 `cannot find function encode_prototype` / `encode_context`。

- [ ] **Step 3: 最小实现**

在 `encode_comment` 之后追加：

```rust
/// `Prototypes` body: BINARY bytes, i64be address, one byte boolean.
pub(crate) fn prototype_body_len(bytes: Option<&[u8]>) -> Result<usize, ProjectError> {
    let mut total = 4 + 8 + 1;
    if let Some(b) = bytes {
        i32::try_from(b.len()).map_err(|_| ProjectError::Malformed("prototype.len"))?;
        total += b.len();
    }
    Ok(total)
}

pub(crate) fn encode_prototype(
    bytes: Option<&[u8]>,
    address: i64,
    in_delay_slot: bool,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = prototype_body_len(bytes)?;
    if out.len() < need {
        return Err(ProjectError::Malformed("prototype.out"));
    }
    let mut at = 0usize;
    match bytes {
        None => {
            out[..4].copy_from_slice(&(-1i32).to_be_bytes());
            at = 4;
        }
        Some(b) => {
            out[..4].copy_from_slice(&(b.len() as i32).to_be_bytes());
            out[4..4 + b.len()].copy_from_slice(b);
            at = 4 + b.len();
        }
    }
    out[at..at + 8].copy_from_slice(&address.to_be_bytes());
    at += 8;
    out[at] = u8::from(in_delay_slot);
    Ok(at + 1)
}

/// `ContextTable` body: one STRING field (`-1` null).
pub(crate) fn context_body_len(text: Option<&[u8]>) -> Result<usize, ProjectError> {
    let mut total = 4;
    if let Some(b) = text {
        i32::try_from(b.len()).map_err(|_| ProjectError::Malformed("context.len"))?;
        total += b.len();
    }
    Ok(total)
}

pub(crate) fn encode_context(
    text: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize, ProjectError> {
    let need = context_body_len(text)?;
    if out.len() < need {
        return Err(ProjectError::Malformed("context.out"));
    }
    match text {
        None => {
            out[..4].copy_from_slice(&(-1i32).to_be_bytes());
            Ok(4)
        }
        Some(b) => {
            out[..4].copy_from_slice(&(b.len() as i32).to_be_bytes());
            out[4..4 + b.len()].copy_from_slice(b);
            Ok(4 + b.len())
        }
    }
}
```

- [ ] **Step 4: 跑测试确认通过**

Run: `cargo test --offline code::`
Expected: 全 `ok`，含既有 proto/context 解码用例。

- [ ] **Step 5: 提交**

```bash
git add native/ghidra-native/src/db/code.rs
git commit -m "code(M3-4): Prototypes/ContextTable 行编码器与 Java 字节 golden（Task 1）"
```

### Task 2: C ABI 追加 4 个导出

**Files:**
- Modify: `native/ghidra-native/include/ghidra_native_db.h`
- Modify: `native/ghidra-native/src/db/ffi_code.rs`

- [ ] **Step 1: 先写头声明（红）**

在 `gn_code_comment_decode` 之后追加：

```c
/* LS-2 code-M3-4: the same row-body contract for `Prototypes` and
 * `ContextTable`. Offsets are relative to the body start; len == -1 is null. */
typedef struct gn_code_proto_fields {
    int32_t bytes_off, bytes_len;
    int64_t address;
    uint8_t in_delay_slot;
    uint8_t pad[7];
} gn_code_proto_fields;

typedef struct gn_code_context_fields {
    int32_t off, len;
    int32_t pad;
} gn_code_context_fields;

GN_API int32_t gn_code_proto_encode(const uint8_t *bytes, int32_t bytes_len,
                                    int64_t address, uint8_t in_delay_slot,
                                    uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_proto_decode(const uint8_t *body, int32_t body_len,
                                    gn_code_proto_fields *out);
GN_API int32_t gn_code_context_encode(const uint8_t *text, int32_t text_len,
                                      uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_context_decode(const uint8_t *body, int32_t body_len,
                                      gn_code_context_fields *out);
```

Run: `powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-code-m1.ps1`
Expected: `FAIL header-export-count`（声明 34 / 导出 30）。

- [ ] **Step 2: Rust 侧实现**

在 `GnCodeCommentFields` 后追加两个结构，并在文件末尾追加四个导出（复用 `out_slice` / `require_out` /
`blob_arg` / `body_arg` / `malformed_body` / `blob_slice`）：

```rust
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnCodeProtoFields {
    pub bytes_off: i32,
    pub bytes_len: i32,
    pub address: i64,
    pub in_delay_slot: u8,
    pub pad: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnCodeContextFields {
    pub off: i32,
    pub len: i32,
    pub pad: i32,
}
```

`gn_code_proto_encode` 用 `out_slice` + `require_out` + `code::prototype_body_len` 先判容量（不足 →
`GN_E_BUFFER_TOO_SMALL`），再 `code::encode_prototype`；`gn_code_proto_decode` 用 `body_arg` +
`code::decode_prototype` + `blob_slice`，写 `bytes_off/bytes_len/address/in_delay_slot`；
`gn_code_context_encode/decode` 同构（解码用 `code::decode_context`）。

- [ ] **Step 3: 跑 cargo（红→绿）**

Run: `cargo test --offline`
Expected: 0 failed（新导出编过，既有 565 条全绿）。

- [ ] **Step 4: 门禁回到 PASS**

Run: `verify-code-m1.ps1`
Expected: `header-export-count` 34=34，`abi-append-only` PASS。

- [ ] **Step 5: 提交**

```bash
git add native/ghidra-native/include/ghidra_native_db.h native/ghidra-native/src/db/ffi_code.rs
git commit -m "code(M3-4): 行编解码 ABI 追加 Prototypes/ContextTable 四个导出（Task 2）"
```

### Task 3: Java `NativeCodeRowCodec` 扩两表

**Files:**
- Modify: `Ghidra/Framework/DB/src/main/java/db/NativeCodeRowCodec.java`
- Modify: `Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java`

- [ ] **Step 1: 先写失败用例（红）**

在 `NativeCodeRowCodecTest` 追加（`PROTO_SCHEMA` / `CONTEXT_SCHEMA` 已存在）：

```java
	@Test
	public void prototypeKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		long[] addresses = { 0, 1, -1, 0x1000, Long.MAX_VALUE, Long.MIN_VALUE };
		byte[][] blobs = { null, new byte[0], new byte[] { (byte) 0xDE, (byte) 0xAD },
				new byte[4096] };
		for (long address : addresses) {
			for (byte[] blob : blobs) {
				for (boolean delay : new boolean[] { false, true }) {
					DBRecord r = PROTO_SCHEMA.createRecord(0);
					if (blob == null) {
						r.setNull(0);
					}
					else {
						r.setBinaryData(0, blob);
					}
					r.setLongValue(1, address);
					r.setBooleanValue(2, delay);
					assertSameBody(PROTO_SCHEMA, r);
				}
			}
		}
	}

	@Test
	public void contextKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		String[] values = { null, "", "0", "abc", "\u4e2d\u6587",
				new java.math.BigInteger("-123456789012345678901234567890").toString(),
				"9".repeat(4000) };
		for (String value : values) {
			DBRecord r = CONTEXT_SCHEMA.createRecord(0);
			setStringOrNull(r, 0, value);
			assertSameBody(CONTEXT_SCHEMA, r);
		}
	}

	@Test
	public void prototypeAndContextRowsRoundTrip() throws Exception {
		requireLoader();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = db.startTransaction();
			Table protos = db.createTable("Prototypes", PROTO_SCHEMA);
			Table contexts = db.createTable("ContextTable", CONTEXT_SCHEMA);
			DBRecord proto = PROTO_SCHEMA.createRecord(3);
			proto.setBinaryData(0, new byte[] { 1, 2, 3 });
			proto.setLongValue(1, 0x2000);
			proto.setBooleanValue(2, true);
			protos.putRecord(proto);
			DBRecord ctx = CONTEXT_SCHEMA.createRecord(3);
			ctx.setString(0, "12345678901234567890");
			contexts.putRecord(ctx);
			db.endTransaction(tx, true);

			assertTrue(protos.hasNativeStorageForTest());
			assertTrue(contexts.hasNativeStorageForTest());
			DBRecord protoRead = protos.getRecord(3);
			assertArrayEquals(new byte[] { 1, 2, 3 }, protoRead.getBinaryData(0));
			assertEquals(0x2000, protoRead.getLongValue(1));
			assertTrue(protoRead.getBooleanValue(2));
			assertEquals("12345678901234567890", contexts.getRecord(3).getString(0));
			assertTrue(NativeCodeRowCodec.encodes() > 0);
		}
		finally {
			db.close();
		}
	}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `.\gradlew --console=plain --offline :DB:test -I docs\programdb\tools\native-code.init.gradle --tests db.NativeCodeRowCodecTest`
Expected: 三个新用例 FAIL（`schema must select the kernel codec`）。

- [ ] **Step 3: 实现**

`NativeCodeRowCodec`：

- `Kind` 增 `PROTOTYPE, CONTEXT`；
- `forSchema` 增两分支：
  - `fields.length == 3 && "Keys".equals(schema.getKeyName()) && BINARY, LONG, BOOLEAN &&
    "Bytes"/"Address"/"InDelaySlot"`；
  - `fields.length == 1 && "Keys".equals(schema.getKeyName()) && STRING &&
    "Register Context"`；
- `encode` 增两分支：`PROTOTYPE` 在 `Arena.ofConfined()` 内复制 `record.getBinaryData(0)` 后调用
  `codeProtoEncodeH`；`CONTEXT` 复制 `record.getString(0)` 的 UTF-8 字节后调用 `codeContextEncodeH`；
- `decode` 增两分支：
  - `PROTOTYPE`：读 `bytes_off/bytes_len`（偏移 0/4）、`address`（偏移 8，`JAVA_LONG`）、
    `in_delay_slot`（偏移 16）；`len < 0` → `setNull(0)`，否则 `setBinaryData(0, slice)`；
    `setLongValue(1, address)`；`setBooleanValue(2, delay != 0)`；
  - `CONTEXT`：读 `off/len`（偏移 0/4），`len < 0` → `setNull(0)`，否则 `setString(0, UTF-8)`。

`NativeTableStorage.Loader` 追加四个 `MethodHandle` 与绑定：

```java
final MethodHandle codeProtoEncodeH;     // (ptr,i32,i64,u8,ptr,i32,ptr)->i32
final MethodHandle codeProtoDecodeH;     // (ptr,i32,ptr)->i32
final MethodHandle codeContextEncodeH;   // (ptr,i32,ptr,i32,ptr)->i32
final MethodHandle codeContextDecodeH;   // (ptr,i32,ptr)->i32
```

- [ ] **Step 4: 跑测试确认通过**

Run: `.\gradlew --console=plain --offline :DB:test -I docs\programdb\tools\native-code.init.gradle --tests db.NativeCodeRowCodecTest`
Expected: 全绿；XML `tests/failures/errors/skipped` 核对。

- [ ] **Step 5: 提交**

```bash
git add Ghidra/Framework/DB/src/main/java/db/NativeCodeRowCodec.java \
        Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java \
        Ghidra/Framework/DB/src/test/java/db/NativeCodeRowCodecTest.java
git commit -m "code(M3-4): Prototypes/ContextTable 行体编解码归内核（Task 3）"
```

### Task 4: 键分配用例 + 静态门禁

**Files:**
- Modify: `Ghidra/Framework/DB/src/test/java/db/NativeCodeRowCodecTest.java`
- Modify: `docs/programdb/tools/verify-code-m1.ps1`

- [ ] **Step 1: 写键分配用例（先红）**

```java
	@Test
	public void prototypeKeyAllocationIsMaxKeyPlusOne() throws Exception {
		requireLoader();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			Table protos = db.createTable("Prototypes", PROTO_SCHEMA);
			assertTrue(protos.hasNativeStorageForTest());
			long tx = db.startTransaction();
			assertEquals("empty table allocates 0", 0, protos.getKey());
			putProto(protos, 0);
			putProto(protos, 1);
			putProto(protos, 2);
			assertEquals(3, protos.getKey());
			putProto(protos, 1); // overwrite must not move the allocator
			assertEquals(3, protos.getKey());
			db.endTransaction(tx, true);
			assertEquals(3, protos.getKey());

			// A rolled-back insert must not consume an ID.
			tx = db.startTransaction();
			putProto(protos, 7);
			assertEquals(8, protos.getKey());
			db.endTransaction(tx, false);
			assertEquals(3, protos.getKey());

			// undo / redo move the ledger with the row.
			tx = db.startTransaction();
			putProto(protos, 3);
			db.endTransaction(tx, true);
			assertEquals(4, protos.getKey());
			db.undo();
			assertEquals(3, protos.getKey());
			db.redo();
			assertEquals(4, protos.getKey());
		}
		finally {
			db.close();
		}
	}

	private static void putProto(Table table, long key) throws Exception {
		DBRecord r = PROTO_SCHEMA.createRecord(key);
		r.setBinaryData(0, new byte[] { 1 });
		r.setLongValue(1, key);
		r.setBooleanValue(2, false);
		table.putRecord(r);
	}
```

Run: 上述 `:DB:test --tests db.NativeCodeRowCodecTest`
Expected: 通过（键分配本来就是 `Table` 的行为；此用例是回归钉，不是新实现）。若 `undo/redo` 后不相等，
说明 `TableRecord` 的 `maxKey` 账目与行不一致，必须停下修账目，不得改用例。

- [ ] **Step 2: 门禁追加两项**

在 `verify-code-m1.ps1` 末尾（`if ($failed -eq 0)` 之前）追加：

```powershell
# 11. LS-2 code-M3-4: `Prototypes`/`ContextTable` select the kernel codec too.
$codec = Join-Path $Repo 'Ghidra\Framework\DB\src\main\java\db\NativeCodeRowCodec.java'
$codecText = Get-Content -Path $codec -Raw
if (($codecText -match 'PROTOTYPE') -and ($codecText -match '"Bytes"') -and
    ($codecText -match 'CONTEXT') -and ($codecText -match '"Register Context"')) {
    Pass 'rowcodec-proto-context-schemas'
}
else {
    Fail 'rowcodec-proto-context-schemas' 'schema match for Prototypes/ContextTable is missing'
}

# 12. Key allocation stays the table record ledger, not a kernel allocator.
$keyExports = @(Select-String -Path $header -Pattern '\bgn_code_[a-z0-9_]*key')
$tableText = Get-Content -Path (Join-Path $Repo 'Ghidra\Framework\DB\src\main\java\db\Table.java') -Raw
if (($keyExports.Count -eq 0) -and ($tableText -match 'long maximum = getMaxKey\(\)')) {
    Pass 'rowcodec-key-allocation-single'
}
else {
    Fail 'rowcodec-key-allocation-single' ("key exports={0}" -f $keyExports.Count)
}
```

Run: `verify-code-m1.ps1`
Expected: `RESULT PASS`，15 项全 PASS。

- [ ] **Step 3: 变异体红测**

1. 从 `forSchema` 删掉 `PROTOTYPE` 分支 → `rowcodec-proto-context-schemas` FAIL；
2. 把头文件里加一行 `GN_API ... gn_code_proto_key(...)` → `rowcodec-key-allocation-single` FAIL；
3. 把 `Table.getKey` 的 `long maximum = getMaxKey();` 改成 `long maximum = 0;` → 同上 FAIL。

每次运行脚本确认 FAIL，再 `git checkout --` 还原。

- [ ] **Step 4: 提交**

```bash
git add Ghidra/Framework/DB/src/test/java/db/NativeCodeRowCodecTest.java docs/programdb/tools/verify-code-m1.ps1
git commit -m "code(M3-4): 键分配与两表行编解码门禁用例（Task 4）"
```

### Task 5: 全量验证、证据与文档

**Files:**
- Create: `docs/programdb/evidence/l2-code/20261211-code-m3-4/`
- Modify: `docs/programdb/decision-log.md`（DA108）
- Modify: `docs/programdb/design/l2-slice-code-design.md`（§3.3 进展）
- Modify: `docs/programdb/plans/2026-12-11-ls2-code-m3-rowcodec.md`（§1.2 M3-4 状态）

- [ ] **Step 1: 三套验证**

```powershell
cargo test --offline 2>&1 | Tee-Object -FilePath docs\programdb\evidence\l2-code\20261211-code-m3-4\cargo-test.log
.\gradlew --console=plain --offline :DB:test -I docs\programdb\tools\native-code.init.gradle 2>&1 | Tee-Object -FilePath docs\programdb\evidence\l2-code\20261211-code-m3-4\db-test.log
.\gradlew --console=plain --offline :Base:test -I docs\programdb\tools\native-code.init.gradle --tests ghidra.program.database.code.CodeManagerTest --tests ghidra.program.database.code.CodeManager64Test --tests ghidra.program.database.code.ListingTest 2>&1 | Tee-Object -FilePath docs\programdb\evidence\l2-code\20261211-code-m3-4\base-test.log
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\verify-code-m1.ps1 2>&1 | Tee-Object -FilePath docs\programdb\evidence\l2-code\20261211-code-m3-4\gate.log
```

复制 `Ghidra/Framework/DB/build/test-results/test/TEST-*.xml` 与
`Ghidra/Features/Base/build/test-results/test/TEST-*.xml` 到 `xml/db`、`xml/base`；按 XML 四元组判定，
不以 Gradle 退出码为准（`ignoreFailures=true`）。

- [ ] **Step 2: `RESULT.md`**

写清：本批范围（两表行体 + 键分配回归）；用例名（字节等价三组、e2e、回滚/undo/redo、键分配）；
`NativeCodeRowCodec.encodes/decodes` 观测值；XML 四元组；门禁 15/15；
以及「M3-5/6/7 仍阻塞（原因见 DA110：mem 无交付或计划，M3-5 另与契约 §10.1-4 冲突），
M3-10/11 未完成，code 片不宣称完成」。

- [ ] **Step 3: 文档更新**

- `decision-log.md` DA108：M3-4 范围、键分配留 `Table` 的三条理由、ABI 30→34、未覆盖项。
- 设计 §3.3：注明 `Prototypes`/`ContextTable` 行体已归内核，地址键（M3-5）仍待。
- M3 计划 §1.2：M3-4 状态改为「已完成」并指向证据。

- [ ] **Step 4: 提交**

```bash
git add docs/programdb
git commit -m "docs(code): 记 M3-4 两表行所有权与键分配裁定（Task 5）"
```

---

## 5. 验收判据

1. 两个 schema 的 `NativeCodeRowCodec.encode` 与 `DBRecordCodec.encode` 逐字节相同（null/空/UTF-8/边界整数/4KB）。
2. ON 写入后 `Table.getRecord` 字段正确，`NativeCodeView` 的 proto/context 读回一致。
3. `endTransaction(false)` / `undo()` / `redo()` 后两表行可读且值正确。
4. `getKey()` 在空表、插入后、覆盖后、回滚后、undo/redo 后都等于当前最大键 + 1。
5. ABI 34=34、`abi-append-only` PASS、`gn_code_*_put/delete` 计数 0。
6. `:DB:test`、三个 Base 用例、`cargo test` 与 2026-12-11 基线相比无新增 failed。

## 6. 未覆盖项（明确不在本批）

- `AddressMapDB` 地址键编码（M3-5；阻塞：mem 无交付或计划，且与契约 §10.1-4 冲突，待 DA110 裁决）。
- 三路归并下沉与 `memoryChanged` 契约（M3-6/7；阻塞：mem 无地址集投影/事件时机的交付或计划）。
- `Property Map - Lengths`（M3-8，已移出本片）、`CommentHistory`（M3-9，本片不做）。
- 交叉打开矩阵（M3-10）与契约 L2 条款（M3-11）：本批之后单独做。

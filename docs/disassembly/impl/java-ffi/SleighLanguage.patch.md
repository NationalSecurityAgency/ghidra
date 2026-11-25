# SleighLanguage.patch.md — 真实 `SleighLanguage.java` 补丁说明

> **本文件不直接改产品代码。** 集成任务按本说明把改动应用到
> `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/app/plugin/processors/sleigh/SleighLanguage.java`。
> 行号基于 2026-11-24 实读的 `SleighLanguage.java`（共 1523 行）。

## 0. 目标

在 `SleighLanguage.parse`（:378-418）内部把纯解码工作分派给 `FfiDisassemblerBackend`，
同时保持对外 API、缓存语义、异常契约完全不变（java-mount-design.md §2）。

## 1. 字段区（在 :110-114 附近，构造区之前插入）

现有字段区尾部（:100-104）：

```java
	private SortedMap<String, ManualEntry> manual = null;
```

**在其后插入**（与 `manual` 同段）：

```java
	/** FFI 后端句柄；未加载 / 不支持 / 未启用时保持 null，全程走 Java fallback。 */
	private FfiDisassemblerBackend ffiBackend;
	/** 进程级开关 + 架构白名单判定结果，构造时确定；运行期不再读系统属性。 */
	private boolean ffiEnabled;
```

> 位置在 `instructProtoMap`（:95）之后、`manual`（:104）之后均可；不修改
> `instructProtoMap` 及其初始化（:193）。

## 2. 构造函数（在 :113 之后插入）

现有构造函数（:110-114）：

```java
	SleighLanguage(SleighLanguageDescription description, TaskMonitor monitor)
			throws SleighException {
		this.description = description;
		initialize(false, monitor);
	}
```

**在 `initialize(false, monitor);` 之后、`}` 之前插入**：

```java
		// --- FFI 后端（灰度）：开关 + 架构白名单判定，构造期一次完成 ---
		// 开关默认 false；库缺失 / init 失败只记日志并置 ffiEnabled=false，
		// 不抛异常，构造照常完成，parse 走 Java fallback（DA1-Q3）。
		try {
			FfiDisassemblerBackend backend = FfiDisassemblerBackend.load(null);
			String langId = getLanguageID() != null ? getLanguageID().getIdAsString() : null;
			if (backend.isEnabled() && langId != null && backend.matchesArch(langId)) {
				this.ffiBackend = backend;
				this.ffiEnabled = true;
			}
			else {
				// 未命中白名单或未启用：保持 null，全程 Java。
				backend.close();
			}
		}
		catch (Throwable t) {
			// 构造期任何失败都不得影响 Language 注册。
			this.ffiEnabled = false;
			this.ffiBackend = null;
			Msg.warn(this, "FFI backend unavailable for " + getLanguageID()
					+ "; using Java Sleigh path", t);
		}
```

> 说明：`FfiDisassemblerBackend.load(null)` 内部已读 `ENABLE_PROP`，关闭时返回
> `available=false`，这里再判 `isEnabled()` 双重保险。多实例共享单例后端由
> `FfiDisassemblerBackend` 内部持有；未命中白名单时立即 `close()` 释放句柄。

## 3. parse 分派（在 :381 对齐检查之后、:391 之前插入）

现有 parse 主体（:379-418）：

```java
	@Override
	public InstructionPrototype parse(MemBuffer buf, ProcessorContext context, boolean inDelaySlot)
			throws InsufficientBytesException, UnknownInstructionException {
		if (alignment != 1) {
			if (buf.getAddress().getOffset() % alignment != 0) {
				throw new UnknownInstructionException(
					"Instructions must be aligned on " + alignment + "byte boundary.");
			}
		}

		SleighInstructionPrototype res = null;

		try {
			SleighInstructionPrototype newProto =
				new SleighInstructionPrototype(this, buf, context, contextcache, inDelaySlot, null);
			Integer hashcode = newProto.hashCode();

			// get existing proto and use it
			// if doesn't exist in map, cache info and store new proto
			res = instructProtoMap.computeIfAbsent(hashcode, h -> {
				newProto.cacheInfo(buf, context, true);
				return newProto;
			});

			if (inDelaySlot && res.hasDelaySlots()) {
				throw new NestedDelaySlotException();
			}
		}
		catch (MemoryAccessException e) {
			throw new InsufficientBytesException(e.getMessage());
		}

		try {
			SleighParserContext protoContext = res.getParserContext(buf, context);
			protoContext.applyCommits(context);
		}
		catch (Exception e) {
			throw new UnknownInstructionException();
		}
		return res;
	}
```

**在 `SleighInstructionPrototype res = null;`（:388）之后、`try {`（:390）之前插入**：

```java
		// --- FFI 分派（灰度）：尝试一次 FFI 解码，成功则复用现有缓存 + context 路径 ---
		if (ffiEnabled && ffiBackend != null) {
			try {
				FfiDisassemblerBackend.FfiDecodedResult r = ffiBackend.decodeOne(
					buf, context, inDelaySlot,
					getLanguageID() != null ? getLanguageID().getIdAsString() : null,
					null /* slaPath 首版由 archId 推导；可为 null */);
				// 仅在 native 成功且字段可用于包装 proto 时走 FFI 分支。
				// status!=0（1=Unknown / 3=NestedDelaySlot 等）时回退 Java 路径。
				if (r != null && r.isOk() && r.length > 0) {
					// 关键：仍用 Java 构造计算 hashcode（:391-392），保证与 Java 路径
					// 完全相同的 buf+context 快照 -> hashcode 天然一致（§4）。
					SleighInstructionPrototype newProto =
						new SleighInstructionPrototype(this, buf, context, contextcache,
							inDelaySlot, null);
					// 用 FFI 字段填充/校验（见下方 §4.1 映射说明）。
					applyFfiFields(newProto, r);
					Integer hashcode = newProto.hashCode();

					res = instructProtoMap.computeIfAbsent(hashcode, h -> {
						newProto.cacheInfo(buf, context, true);
						return newProto;
					});

					if (inDelaySlot && res.hasDelaySlots()) {
						throw new NestedDelaySlotException();
					}

					SleighParserContext protoContext = res.getParserContext(buf, context);
					protoContext.applyCommits(context);
					return res;
				}
				// r == null 或 status!=0：落入下方 Java 路径。
			}
			catch (NestedDelaySlotException e) {
				throw e; // 嵌套延迟槽语义必须传播，不回退。
			}
			catch (InsufficientBytesException e) {
				throw e; // 字节不足语义必须传播。
			}
			catch (UnknownInstructionException e) {
				throw e; // 未知指令语义必须传播。
			}
			catch (Throwable t) {
				// FFI 失败：记采样日志，落入下方 Java 路径（不得污染缓存）。
				// Msg.debug(this, "FFI decode failed; falling back to Java", t);
			}
		}
```

> **关键约束**：
> - `ffiEnabled && ffiBackend != null` 是唯一的 FFI 入口条件；构造期未启用时这里短路，parse 行为与现状逐字节一致。
> - FFI 成功路径**必须复用** :397-400 的 `computeIfAbsent`/`cacheInfo` 与 :411-412 的 `getParserContext`/`applyCommits`（本补丁在 FFI 分支内原样保留这两段，避免与 Java 路径分叉）。
> - FFI 失败不得留下半构造 proto、不得污染 `instructProtoMap`、不得部分 `applyCommits`（java-mount-design.md §2.5）。
> - `NestedDelaySlotException` / `InsufficientBytesException` / `UnknownInstructionException` 在 FFI 分支内**原样传播**，不回退——这是语义等价的硬要求（§4.2）。

## 4. hashCode 一致性（关键强调点）

### 4.1 :391-392 与 :397-400 **原样保留**

```java
			SleighInstructionPrototype newProto =
				new SleighInstructionPrototype(this, buf, context, contextcache, inDelaySlot, null);
			Integer hashcode = newProto.hashCode();
			...
			res = instructProtoMap.computeIfAbsent(hashcode, h -> {
				newProto.cacheInfo(buf, context, true);
				return newProto;
			});
```

**FFI 分支也必须原样包含这两段**，不得用「从 native 结果反推 hashcode」或「跳过 Java 构造」：

- `SleighInstructionPrototype.hashCode()` 直接返回缓存字段 `hashcode`（`SleighInstructionPrototype.java:417-419`）；`equals` 完全信任 hash（`:421-427`「Trust entirely in hash」）。
- `instructProtoMap`（:95/:397-400）以 hashcode 为 key；若 FFI 与 Java 对同一输入得到不同 hashcode，同一指令会被缓存两份，语义与内存双输。
- `cacheInfo(buf, context, true)`（:398）用**与 Java 路径完全相同的 `buf` + `context` 快照**计算 hashcode，因此保留 Java 构造 + `cacheInfo` 使 hash 天然一致（java-mount-design.md §4.2）。

### 4.2 `applyFfiFields` 的职责（映射，见 §4.3）

FFI 分支里 `new SleighInstructionPrototype(...)` 构造后、`cacheInfo` 前，用 FFI 结果**校验/填充** proto 的字段，但**不得改变 hashcode 计算所依赖的 `buf`/`context` 入参**。建议把映射抽成包私有静态方法：

```java
	/**
	 * 用 FFI 结果校验/填充 SleighInstructionPrototype。
	 * 只填充 native 字段（length/mnemonic/flowType/flows/pcode/delaySlot*/fallThrough），
	 * 不改动 hashcode 计算所依赖的 buf/context 快照。
	 */
	private static void applyFfiFields(SleighInstructionPrototype proto,
			FfiDisassemblerBackend.FfiDecodedResult r) {
		// 1) length / mnemonic / flowType / flows —— 见 §4.3 映射表
		// 2) pcode[] —— 把 FfiPcodeOp 转成 PcodeOp 数组
		// 3) delaySlotByteCount / delaySlotDepth / hasDelaySlots / isInDelaySlot
		// 4) contextCommitDelta 由 SleighParserContext.applyCommits 处理（FFI 分支复用原段）
		// 校验失败抛 FfiDecodeException（内部类）让 parse 落入 Java 路径。
		throw new UnsupportedOperationException(
			"TODO: integration step fills field mapping per §4.3");
	}
```

### 4.3 字段映射表（java-mount-design.md §4.1）

| proto 字段 / 方法 | Java 来源 | native 来源（FfiDecodedResult） | 必须逐值相等 |
|---|---|---|---|
| `length`（:95） | 字节消费数 | `r.length` | **是** |
| `mnemonic`（:90） | printAssembly 文本 | `r.mnemonic` | **是** |
| `flowType`（:118） | 决策树 + context | `r.flowType` | **是** |
| `flows[]`（:183） | getFlows | `r.flows`（含 NO_ADDRESS 语义） | **是** |
| `pcode[]`（:290） | getPcode | `r.pcode`（FfiPcodeOp 数组） | **是逐 op** |
| `delaySlotByteCount`（:135） | cacheInfo 缓存 | `r.delaySlotByteCount` | **是** |
| `fallThrough`（:161/:172） | addr + length | `r.fallThrough`（= address+length） | **是** |
| `contextCommitDelta`（SleighParserContext:130-138） | addCommit | `r.contextDeltas`（五元组） | **是** |
| `status` | 异常路径 | `r.status`（0/1/2/3/4） | **是**（决定 fallback） |
| `isInDelaySlot`（:140） | 构造入参 inDelaySlot | `r.isInDelaySlot` | 是 |

> `status != 0` 的指令不进 FFI 分支（parse 已判 `r.isOk()`），由 Java 路径原样抛对应异常（:402-404 `NestedDelaySlotException`、:406-408 `InsufficientBytesException`、:414-416 `UnknownInstructionException`）。

## 5. import 区（在文件顶部 import 块追加）

```java
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend;
import ghidra.app.plugin.processors.sleigh.FfiDisassemblerBackend.FfiDecodedResult;
import ghidra.util.Msg; // 若尚未 import
```

> `FfiDisassemblerBackend` 与 `SleighLanguage` 同包（`ghidra.app.plugin.processors.sleigh`），实际可省略 import；保留显式 import 便于阅读。

## 6. 不改动的部分（硬约束）

- **不改** `instructProtoMap`（:95）及其初始化（:193）。
- **不改** :391-392（`new SleighInstructionPrototype`）与 :397-400（`computeIfAbsent`/`cacheInfo`）的 Java 路径原逻辑。
- **不改** 19 处 `language.parse(...)` 调用点（`Disassembler.java` 4 处 + `ReDisassembler.java` 1 处 + `SleighInstructionPrototype.java` 3 处 + `SleighParserContext.java` 1 处 + `AssemblyBuffer.java` 1 处 + `AbstractAssemblyTreeResolver.java` 1 处 + ...）。
- **不改** delay-slot 7 处 `true` 调用点（`Disassembler.java:998/1052/1376`、`SleighInstructionPrototype.java:479/587/1601`、`SleighParserContext.java:241`）的签名与语义。
- **不改** 任何 `Language` 注册点 / `SleighLanguageProvider` / `DefaultLanguageService`。

## 7. 异常契约（对外不变）

| 场景 | Java 路径 | FFI 分支 | 一致性 |
|---|---|---|---|
| 字节不足 | `InsufficientBytesException`（:406-408） | `r.status=2` → 回退 Java；或 `r.length` 越界 → 回退 | 是 |
| 嵌套延迟槽 | `NestedDelaySlotException`（:402-404） | `r.status=3` → 回退 Java；或 FFI 分支内 `inDelaySlot && res.hasDelaySlots()` → 抛 | 是 |
| 未知指令 | `UnknownInstructionException`（:414-416） | `r.status=1` → 回退 Java | 是 |
| 对齐失败 | `UnknownInstructionException`（:383-384） | 在 :381-386 对齐检查之后，FFI 分支之前；FFI 不参与 | 是 |

## 8. 验收（java-mount-design.md §7.3）

1. **fallback 路径等价**：同一输入，FFI 开/关两条路径 proto 全字段（含 hashcode、`delaySlotByteCnt`、`contextCommitDelta`、`pcode`）完全一致。
2. **缓存命中行为一致**：同一指令连续两次解析，第二次命中 `instructProtoMap`（:397-400）并返回同一对象；FFI 路径不新增重复条目。
3. **19 处调用点零改动**：`git diff` 确认 `Ghidra/**` 仅 `SleighLanguage.java` + 新增 `FfiDisassemblerBackend.java`，其余文件不变。
4. **异常原子性**：`NestedDelaySlotException` / `UnknownInstructionException` 路径无半应用 delta。
5. **灰度回滚**：`-Dghidra.disassembly.ffiBackend.enabled=false` 时全 Java，零行为差异；`archList` 删条目即可按架构回滚。
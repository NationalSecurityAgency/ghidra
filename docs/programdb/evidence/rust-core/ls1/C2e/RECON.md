# T1 LS-1 Unit C2e（跨块写下沉，A5）— 只读侦察 RECON

- 日期：2026-12-16；仓库 `D:\prog\github\ghidra`（只读，未改 tracked 文件、未 commit）。
- 依据：设计 `docs/programdb/design/t1-ls1-c2-fallback-disposition-design.md` §C2e :272-280、§4.1 :300-308、§4.4 :332-345、§5 DA187 D-1/D-5/D-6 :353-360；`docs/programdb/evidence/rust-core/ls1/C2d/CONTRACT.md`；`docs/programdb/design/t1-ls1-closeout-spec.md`（仅约束见 §5）。
- 现状核实（与派发假设的偏差）：工作树 `GN_ABI_VERSION` 仍 `0x0001_0003`（`native/ghidra-native/src/lib.rs:52`）、`NativeMemoryView.EXPECTED_MINOR=3`（`Ghidra/Framework/Db/src/main/java/db/NativeMemoryView.java:103`）、header 仍 298 声明/导出——即 C2d 壳接线 + bump `0x0001_0004` 尚未落盘（CONTRACT.md §6 步骤 4-5）。C2d 内核 kind 6 FileBytes-live 已在树上（下）。

## 1. 内核写导出设计建议（首选：复用结果结构 + 新 status 枚举 + 新导出）

### 1.1 现成可复用件（已核实）

- 跨块读：`gn_mem_get_bytes_at`（`ffi_mem.rs:1969-1978`）→ `cross_read_checked`（`:1818-1945`）；结果 `GnCrossReadResult` 32B（`ffi_mem.rs:1663-1671`，头 `ghidra_native_db.h:2169-2174`）：`count:i64@0, status:i32@8, reserved:i32[2]@12, end_addr:i64@24`；status `GN_CROSS_READ_OK=0/NO_BYTES=1/NOT_SERVED=2/INTERNAL=3/UNINITIALIZED=4`（头 :2177-2191；Rust 常量 `ffi_mem.rs:1676-1691`，仅 `UNINITIALIZED` 公开导出）。
- 跨块循环骨架：`find_block_for_read`（`mem_addr_index.rs:420-430`，crate-internal，未导出 ABI）+ `image_first_kind`（`ffi_mem.rs:1734-1750`）+ `advance_addr`（`:1758-1767`，处理 signed/unsigned 溢出）+ `write_cross_read_result`/`cross_read_internal`（`:1699-1727`）。
- 单块写：`gn_mem_put_into(bm, block_id, offset, src, len) -> i64`（`ffi_mem.rs:1019-1037`）→ `put_into_checked`（`:1040-1085`）→ `plan_write`（`:892-943`）→ `put_spans`（`:958-995`）→ Buffer 直写或 `put_layered`（`:3598-`，prefill original→layered）。
- span 规划：`plan_spans`（`ffi_mem.rs:795-860` 段）统一拒绝 mapped(-12)、Unrouted(-12)、kind6 无 layered 记录(-12)、不可用链(-13)、>2GiB 链偏移(-12)；`plan_write` 额外拒绝 Uninitialized 任意 span(-12, :894-903) 与 FileBytes(kind4) 无 record(-12, :920-935)；kind6 由 `plan_spans` 的记录存在性检查兜底 + `plan_write` 派生 `ShadowSource`(:907-919)。`plan_read` 仅多计 `file_bytes_hits`。
- `SubKind`（`mem.rs:38-74`）：0 BitMapped / 1 ByteMapped / 2 Buffer / 3 Uninitialized / 4 FileBytes / 5 Unrouted(wire-only) / 6 FileBytesLive(wire-only)；`from_u8` 6/7 分支 :79-91（7 拒绝）。
- 事件：`put_into_checked` 全成功才 `emit_bytes_changed`（`ffi_mem.rs:1080`，实现 :1098-1117，`GN_EV_MEM_BYTES_CHANGED=17`，`events.rs:61`），部分写失败不发事件。

### 1.2 推荐导出（最简正确设计）

```c
GN_API int32_t gn_mem_put_bytes_at(gn_handle bm, uint32_t space_id,
                                   int64_t start_offset, const uint8_t *src,
                                   uint32_t len, GnCrossReadResult *out_result);
```

- **结果结构**：直接复用 `GnCrossReadResult`（32B 不变，零新结构体）。语义平移：`count`=已写字节数（oracle `numWritten` 前缀），`status`=写 status（见下），`end_addr`=停下时的循环地址（oracle `addr`），`reserved[2]{0}`。理由：读侧四 status 已与 oracle 对拍（`MemoryMapDB.java:1900-1922`），写侧同形可复用 `NativeMemoryView.CrossReadResult` record（`NativeMemoryView.java:795`）与编解码（:245-266, :1549-1589）。
- **status 枚举**（新宏前缀 `GN_CROSS_WRITE_*`，值与读对齐便于壳共用 switch）：`OK=0`（全写或 oracle 短写：缺块/块首 Uninitialized 后 break，count 为已写前缀）、`NO_BYTES=1`（count==0 且 len>0 且未遇不可服务 span：oracle 抛 `MemoryAccessException("Address "+end_addr+" does not exist in memory")`，须区分于读的 "Unable to read..." 文本）、`NOT_SERVED=2`（下一 run 为 mapped / Unrouted / kind4或6 无 layered 记录 / plan_write -12：**显式失败**，count 为已可靠写入前缀——注意写前缀真实落盘，不可重试）、`INTERNAL=3`（-13 链不可达 / 镜像不一致 / ABI 校验失败，永不当短写）、`UNINITIALIZED=4`（块内 Uninitialized span：oracle 抛 `MemoryAccessException("Attempted to write to an uninitialized block")`，`UninitializedSubMemoryBlock.java:59,64`；count 为已写前缀，可能 0）。
  - **不新增 `READ_ONLY` status**：现行 Java 写路径无只读块概念（写拒绝点只有 Uninitialized/mapped/checkMemoryWrite 的指令重叠检查，`MemoryMapDB.java:745-832`），读侧也没有该 status；引入将无 oracle 对应文本，属新语义。未来若需要，追加 `=5` 即可（append-only）。
- **ABI 返回值**：`0`=循环已跑（读 `out_result.status`）；`-1` bad handle；`-2` illegal arg（null/未对齐 result、len>0 且 src==NULL）；`-101` internal（panic 兜底，`ffi_body!`）。与读侧 `gn_mem_get_bytes_at` 完全一致（头 :2157-2161）。
- **内存所有权**：输入 `src` 只读指针+len，内核不分配输出缓冲、不持有指针（调用期间借用）；`out_result` 调用方提供 8B 对齐 32B 缓冲，内核 `write_unaligned` 写满含 reserved(12-19) 与 pad。写侧无读侧的 8B 对齐要求（`put_into_checked` 注释 :1016-1017：字节拷贝无对齐），故不查 `src` 对齐、只查 NULL（len>0 时）。
- **原子性（部分写口径——最重要）**：**非原子、前缀落盘**。与单块 `put_spans` 一致（:953-957、:1083）：span/block 逐个写，失败即停，已写字节不回滚，`count` 如实报已写前缀；失败 status 2/3/4 时壳禁止 Java 重写余量（见 §2）。这与 Java oracle 不同：`setBytes` 预扫描（`MemoryMapDB.java:2234-2251`）保证地址存在则整段可写、块内 subBlock 写失败才部分落盘；下沉后预扫描职责移入内核循环（见下"两阶段"建议）。**事件**：每块全成功后 `emit_bytes_changed(bm, block_id, offset, total)`（复用 :1098-1117）；中途失败已发事件的块保持已发（与读侧 count 前缀一致），壳不得再 `fireBytesChanged` 全段（重复通知）。
- **循环体**（镜像 `cross_read_checked` :1850-1939，逐条平移）：
  1. `check_handle` → result/src NULL 与对齐门 → len==0 直接 `OK,count=0,end_addr=start` 返回。
  2. `find_block_for_read(bm, space_id, addr)`：None → break（OK 短写；count==0&&total>0&&status==OK → NO_BYTES）。与读同一内部函数，无需新 lookup 导出。
  3. `image_first_kind`：Uninitialized（块首）→ break（OK 短写，oracle `setBytes` 预扫描后实际不可达但保持同构）；BitMapped/ByteMapped → `NOT_SERVED` break（**C5 前显式失败，D-5**）。
  4. `plan_write(bm, block_id, hit.block_offset, remaining)`：`Err(-12)` → 区分原因：span 含 Uninitialized → `UNINITIALIZED`（须在 `put_spans` 前拦截，见下）；其余 -12（mapped 块内 span / Unrouted / 无记录 FileBytes / >2GiB 偏移）→ `NOT_SERVED`；`Err(-13)` → `INTERNAL` 立即返回（已写前缀在 count 中）。
  5. `put_spans(bm, &targets, src_slice)`：成功 → `emit_bytes_changed` → count+=total → 复制推进（`advance_addr`，溢出 break 且 addr 不推进，与读 :1933-1938 同构）；失败(-13) → `INTERNAL` 返回（**不**重试、不回滚）。
  6. `read<=0 || read>remaining` 防御（读 :1916-1926 的写镜像）：零进展且非终态 → `INTERNAL`，防死循环。
- **每块/每调用必调 `plan_write`**：`plan_write` 依赖 `block_id+offset+len` 与当次 `file_bytes_chains` 记录（attach 后重推，见 §5 风险），须逐块现算；不可跨块缓存 plan。单块内多 span 由 `plan_write`→`put_spans` 一次处理（同 `gn_mem_put_into`）。
- **`put_layered` / `gn_mem_put_into` 复用**：零改动复用。注意 `put_into_checked` 的 `emit_bytes_changed` 在成功后发事件——跨块循环逐块调 `put_spans` 后须手动 `emit_bytes_changed`（不能调 `put_into_checked` 整函数再拼循环，否则其参数校验/计数语义重复且 len==0 分支干扰）。即：新内函数 `write_block_into(bm, block_id, offset, src, len) -> Result<(i64/*written*/, Option<WriteStop>), i32>`，内部 `plan_write`+`put_spans`+`emit`，与读侧 `read_block_into`（:1784-1815）对称。

### 1.3 各 span kind 的写处置（汇总，实现时逐条对拍）

| kind | 现状（单块） | 跨块写处置 |
|---|---|---|
| 2 Buffer | `put_spans` 直写 chain.put | 同；全成功 |
| 4 FileBytes 未写层 | 有 record→`put_layered`(prefill)；无 record→-12(:921) | 有 record 同左；无 record→`NOT_SERVED` 显式失败（D-5，绝不写 original） |
| 6 FileBytesLive 已写层 | `plan_spans` 查 record 存在(:816-836) → `put_layered`；无 record -12 | 同左；无 record→`NOT_SERVED`（过期镜像，壳须从 Java oracle 语义抛显式失败，不得静默读 original） |
| 3 Uninitialized 块首 | `plan_write` -12(:898)；oracle `setBytes` 预扫描把块首当"块存在"但 `MemoryBlockDB.putBytes`→`UninitializedSubMemoryBlock.putBytes` 抛错 | 块首：`image_first_kind==Uninitialized` break→OK 短写（与读对称；oracle 预扫描通过后块内写仍抛——差异见下两阶段注） |
| 3 Uninitialized 块内 span | 同上整块拒绝（-12 在写任何字节前？否——`plan_write` 在 :894 先于 :907 检查，整块窗口任一 Uninitialized span 即整块拒绝，**同块前缀也不写**） | **关键差异**：读侧 `read_block_into` 只读前缀后报 status4；写侧若照 `plan_write` 则同块前缀零写。推荐：跨块写在 `plan_write` 前先用 `plan_spans(...,false)` 式预扫（或新增 `plan_write_prefix`）定位首个 Uninitialized span，只写其之前 span 后报 `UNINITIALIZED, count+=prefix`——与 oracle 逐 subBlock 写序列一致（oracle 写到该 span 才抛） |
| 0/1 mapped 块首 | `image_first_kind`→NOT_SERVED（读）；写侧 `rejectMappedWrite` 壳先行拒绝（`MemoryBlockDB.java:527-532`） | `NOT_SERVED`，count=已写前缀；壳抛 `MemoryAccessException("T1: mapped sub-block write is not served by the native memory runtime")`（复用现文案） |
| 0/1 mapped 块内 span | `plan_spans` -12(:795-803) | `NOT_SERVED`（同块前缀：`plan_write` 整块拒绝→前缀不写，与 oracle 逐 subBlock 不同；C2 接受显式失败，C5 下沉时再改前缀语义并登记） |
| 5 Unrouted | `plan_spans` -12(:804-811) | `NOT_SERVED` 显式失败（真正无链段；C2d 后已写层不应再是 Unrouted，见 §5） |
| 缺块（index miss） | oracle 预扫描抛 "Address ... does not exist in memory" | `NO_BYTES`（count==0）或 OK 短写（count>0，oracle 写循环实际会在下块预扫描阶段抛——见两阶段注） |
| 镜像命名链不可打开 / manager 关闭 | -13 | `INTERNAL`（status 3，rc 仍 0 写满 result；gn_last_error 带因），壳 latch + `IllegalStateException` |
| >2GiB 链偏移 | `plan_spans` -12(:851-859) | `NOT_SERVED`（与读同归类；罕见，登记为缺口观察项） |

- **两阶段语义注（实现必须抉择并写进 CONTRACT）**：oracle `setBytes` 是"先预扫描全程（只查块存在+地址溢出，:2234-2251）→ 再逐块写（:2256-2265）"。因此 oracle 对"第 2 块缺失"**零字节写入**即抛 NO_BYTES 类异常；而块内 Uninitialized 是写阶段抛（预扫描放行，写阶段已落前缀）。一次下沉调用无法同时复刻两者：推荐**单趟循环**（与读对称）：缺块后已写前缀保留、status=OK 短写/`NO_BYTES`。这使"跨块缺口"从写前拒绝变为写后短写——须在 C2e CONTRACT 显式登记为与 oracle 的已知偏差，并用测试钉死（§3）。若 owner 不接受，则须内核两趟（先走 `find_block_for_read` 全程预扫再写），代价是循环逻辑翻倍且与 `pushNativeAddrIndex` 代际撕裂窗口相互作用（§5）。**不推荐两趟**（读侧已单趟且在产，写侧保持对称更可审计）。
- **备选（不推荐）**：(a) 新结果结构体 `GnCrossWriteResult`——无字段增量需求，纯增噪音；(b) 沿用 `gn_mem_put_into` 返回 i64 负码循环拼装（壳循环）——正是 C2e 要消除的双写循环；(c) 复用 status 值但不加 `UNINITIALIZED=4`，靠 `gn_last_error` 文本区分——O3 对拍不可靠（读侧 D-3 已裁独立 status，写侧应同裁）。

## 2. 壳设计建议（MemoryMapDB.setBytes 原生快路 + 两写循环删除）

### 2.1 现状（已核实）

- `MemoryMapDB.setBytes(address, source, sIndex, size)`（`:2228-2268`）：写锁内预扫描（块存在 + `addNoWrap` 溢出→`"Attempted to write beyond address space"`）→ 逐块 `block.putBytes(addr, source, offset, n)`（`:2258`）→ `addr = block.getEnd().add(1)`（用 `add` 非 `addNoWrap`，溢出抛 `AddressOverflowException` 未捕获——既有行为，删除时须保留等价终态）。
- `MemoryBlockDB.putBytes(Address,...)`（`:481-500`）：`rejectMappedWrite()`（:483，mapped 块首显式拒绝）→ 写锁 → `checkMemoryWrite`（:486，含映射源块递归检查）→ `putBytes(offset,...,nativeServed)`（:490）→ served 则 `dispatchNativeEvents()` 否则 `fireBytesChanged(addr,n)`。
- 单块私写：`putByte(long,byte)`（`:1186-1203`）/`putBytes(long,...)`（`:1205-1237`）双写循环：`isNativeWriteAvailable() && canRouteWriteToNative(...)` → `putNative`（:869-893，调 `view.putInto`）；失败全量回 Java 逐 subBlock 写（:1223-1234）。`putNative` 对 GAP(-12) 返回 -1 走 Java、对 FAULT latch（:888-891）；**关键**：现产品写回退是"全量重写同字节"（幂等假设 :857-861）——C2e 删除该假设。
- `canRouteWriteToNative`（:835-854）：仅当触及 span 全为 `BufferSubMemoryBlock` 且 `getNativeSegments()!=null` 才放行；FileBytes/Uninitialized/mapped/Unrouted 一律 Java。删除后该门禁与调用点（:1187、:1216）一并消失。
- 探针：`NATIVE_SERVED_WRITES/WRITE_BYTES`（`MemoryBlockDB.java:69-70,135-146`，仅 `putNative` 成功递增 :881-882）；`MemoryMapDB.nativeCrossReads`（:64，读侧 :1902-1915 各 status 都递增）、`memFallbackWarnings`（:61，`countMemFallbackWarning` :342）。
- 脏标记：写路径不调 `addRange`（全类仅 :660 结构集构建处）；`fireBytesChanged`（:1037-1049）= `codeManager.memoryChanged(addr,end)` + `program.setChanged(MEMORY_BYTES_CHANGED,...)`。原生路径靠内核事件经 `dispatchNativeEvents`（:1066-1074）→ dispatcher 回调 `fireBytesChanged` 同样落脏。

### 2.2 推荐接线

- **`MemoryMapDB.setBytes` 新增原生快路（置于预扫描之前、锁内首行）**，镜像读侧 `getBytes`（:1848-1923）门禁顺序：
  1. `!nativeMemEnabled` → 现 Java 双循环原样（switch-off 字节不变，DA186 Q1=a；`setBytes` 的"Java oracle 化"仅限此处，产品其余分发删除）。
  2. `isMappedOracleForTests()`（读侧 :1856-1861 同旗）→ Java 写循环（测试树 oracle，1:1 ByteMapped 语义由此保留）。
  3. `size<=0` → 直接返回（当前循环不入，与读 :1862-1865 一致；注意现 `setBytes` size==0 时预扫描也不入，无异常——保持）。
  4. `source==null || sIndex<0 || sIndex>source.length || size>source.length-sIndex` → **不能**直接走原生（原生无此参数语义校验面）：保留现 Java 入口的历史异常（NPE/AIOOBE 由数组访问自然抛，块级 `putBytes` :1207-1212 的 `IndexOutOfBoundsException`）。即参数窗口错误回 Java 一次，与读 :1866-1871 同构。
  5. `manager==0 || view==null || pushed<0` → Java 写循环（未初始化 map 的 setup 期，与读 :1875-1879 同构；wiring 未就绪不算故障）。
  6. `nativeCrossWriteUnusable`（新 latch，见下）已置 → `IllegalStateException("native cross-block write is latched unusable; ...")`，不回 Java。
  7. 代际：`view.addrIndexGeneration(manager) != pushed` → `IllegalStateException`（同读 :1884-1887；不做受控重推重试——C2a 已定口径，C2e 不扩大）。
  8. `ensureNativeWriteImages(addr, size)`（镜像 `ensureNativeReadImages` :1968-1993，逐 touched block `ensureNativeImage()` 并附带重推 FileBytes chains，见 §5）失败 → `IllegalStateException`。
  9. 一次 `view.putBytesAt(manager, spaceId, addr.getOffset(), source, sIndex, size)`（新 wrapper，§4）；`null` → latch + `IllegalStateException`。
  10. status 映射（`MemoryAccessException` 文本逐字对齐 oracle）：
     - `OK` → 返回（counts 不校验：内核 count 可能 < size（短写），oracle `setBytes` 返回 void 且短写无异常面——块缺失短写时 oracle 实际抛（预扫描），偏差已登记 §1.3；**须在 CONTRACT 用例钉死**）。
     - `NO_BYTES` → `throw new MemoryAccessException("Address " + space.getAddress(endAddr).toString(true) + " does not exist in memory")`（对齐预扫描 :2237-2238）。
     - `UNINITIALIZED` → `throw new MemoryAccessException("Attempted to write to an uninitialized block")`（文案硬编码，与 `UninitializedSubMemoryBlock.putByte:59` 一致；读侧硬编码同法 :1910-1911 先例）。
     - `NOT_SERVED` → `throw new MemoryAccessException("T1: mapped sub-block write is not served by the native memory runtime")`（复用 `rejectMappedWrite` 现文案 :528-531；Unrouted/无记录 FileBytes 同文案——C2 中段可接受，C5/后续按需细分，须登记）。
     - `INTERNAL`/未知 → latch + `IllegalStateException("native cross-block write failed with status "+status)`（同读 :1919-1921）。
- **删除项**：`MemoryBlockDB.canRouteWriteToNative`、`putNative`、`isNativeWriteAvailable`（若仅服务于此两处）、`putByte(long)`/`putBytes(long,...,nativeServed)` 的 Java 逐 subBlock 写循环及其 `nativeServed` 出参、`putBytes(Address)` 内的 `nativeServed→dispatch/fire` 分支。`MemoryBlockDB.putByte/putBytes(Address)` 入口保留（`setByte`、外部调用者经 `MemoryBlock` 接口仍用）但其体改为委托 `memMap.setBytes` 语义？——**不**：推荐 `MemoryBlockDB` 的公共 `putByte/putBytes(Address)` 保留为单块校验层（`checkValid`+`checkMemoryWrite`），存储改走单块 `gn_mem_put_into`（既有 `putInto` wrapper :1052-1090 保留）；跨块入口 `MemoryMapDB.setBytes` 是唯一跨块路径，单块入口不得再被 `setBytes` 循环调用（循环已删）。注意 `setShort/setInt/setLong`（:2271-）全走 `setBytes`，自动受益，无改动。
  - `rejectMappedWrite` 保留于单块入口（块首 mapped 的 `putBytes(Address)` 直调场景）；`setBytes` 快路不依赖它（内核 NOT_SERVED 覆盖块内 mapped span，首块 mapped 在 `image_first_kind` 拦截）。`checkMemoryWrite` 的 mapped 源块递归检查在快路下**仍须执行**（指令重叠语义是产品策略面，非字节存储；读侧快路无对称检查是因读无此面）——快路在 downcall 前对**首块**做 `checkMemoryWrite`？跨块时非首块的指令检查由谁做？oracle 是逐块 `putBytes→checkMemoryWrite`。推荐：快路前用现有块表对 touched 全部非 mapped 块逐一 `checkMemoryWriteNonMappedBlock`（纯检查、无存储），与 `ensureNativeWriteImages` 同一次遍历完成；mapped 首块直接由 `rejectMappedWrite` 语义在快路前以现文案拒绝（保持"mapped 写零字节落盘"不变式）。此点须与 C2c 读侧口径并列登记。
- **latch/探针**：新增 `MemoryMapDB.nativeCrossWriteUnusable`（volatile boolean，镜像读 latch :1880-1883, :2000-2006）+ `nativeCrossWrites` AtomicLong（镜像 `nativeCrossReads` :64；OK/NO_BYTES/UNINITIALIZED/NOT_SERVED 四终态各递增，INTERNAL latch 路径不递增——与读 :1902-1915 一致）；`resetNativeCrossReadCountsForTests` 同类加写计数清零。单块 `NATIVE_SERVED_WRITES/WRITE_BYTES` 探针：单块 `putInto` 路径保留则探针保留（语义=单块入口直调的内核写）；快路成功**不**递增该探针（跨块归 `nativeCrossWrites`），避免双计——须在字段注释写明。`latchNativeUnusable`（块级，:902-918）保留给单块路径与 image 推送故障。
- **wasChanged/脏跟踪**：快路成功（status OK）后调 `dispatchNativeEvents()` **一次**（内核已按块发 `GN_EV_MEM_BYTES_CHANGED`，dispatcher 回 `fireBytesChanged` 落 `setChanged`，同单块现行 :492-497）。部分成功后抛 NOT_SERVED/UNINITIALIZED/INTERNAL 时：已发事件的块由 dispatcher 在 `dispatchNativeEvents()` 中交付（抛异常前先 dispatch 一次），**不得**再对全范围 `fireBytesChanged`（会对已写前缀与未写后缀同时标记脏——比 oracle 更宽）。`NO_BYTES`（count==0）零事件零脏。**不**需要 `addRange`（写路径从不调它；结构集脏标记走 `setChanged` 事件面）。

## 3. 测试矩阵（红/绿，精确命名）

### 3.1 Java 侧（开关开，`-I docs/programdb/tools/native-mem.init.gradle`；文件 `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/`）

改写/新增于 `FileBytesWritePathTest.java`（现 6 例 :133/:194/:258/:310/:351/:395；`testSingleByteWriteKeeps...` (:169-184) 的"写后内核不再服务"断言在 C2d+C2e 后须改为"写后经 kind6 服务且 `fileBytesHits` 按读递增、`FILE_BYTES_SKIPPED` 不增"——此即红锚点）+ 新增 `CrossBlockWriteNativeTest.java`（参照 `MemoryBlockNativeReadTest` 结构）：

| # | 用例 | 断言要点 |
|---|---|---|
| W1 | `testCrossBlockWriteAcrossBlockTail()` | 两相邻 Buffer 块，`setBytes` 从块1尾-2 写 6B 跨界；两块字节=预期；`nativeCrossWrites==1`；事件恰两块各一（`MEMORY_BYTES_CHANGED` 范围并集=写入区间） |
| W2 | `testCrossBlockWriteLayerBoundary()` | FileBytes 块（≥2 层）末层尾跨块写（次块 Buffer）；layered 链字节与 Java oracle 逐字节一致；original 链不变；新触节点 prefill=original 对应节点后改写 |
| W3 | `testFileBytesWriteAtMaxBufferOffsets()` | offset=0/1/last、len=1/max/max+1（`maxBufferSize`=layer size）在单 FileBytes 块内直写（不跨块亦须走 `gn_mem_put_into` 新 remember 路径）；预填节点字节+改写字节逐字节等于 `FileBytes.putBytes` oracle |
| W4 | `testWriteToBlockInteriorUninitializedRejected()` | Buffer span 尾接 Uninitialized span 同块：写跨入未初始化段 → `MemoryAccessException("Attempted to write to an uninitialized block")`；前缀 N 字节已落盘且读回一致；未初始化段计数不变（无假事件） |
| W5 | `testWriteToMappedBlockFailsExplicitly()` | 首块 mapped（ByteMapped）→ `MemoryAccessException("T1: mapped sub-block write is not served by the native memory runtime")`，源块字节零改动；次块 mapped（首块 Buffer 写 4B 后）→ 同异常 + 首块 4B 已写（钉死 §1.3 单趟偏差） |
| W6 | `testWriteAtMissingBlockThrowsNoBytes()` | `setBytes` 起点落在块间隙 → `MemoryAccessException("Address 0x... does not exist in memory")`；`nativeCrossWrites` 递增；`memFallbackWarnings==0` |
| W7 | `testSwitchOffWriteIsUnchanged()` | 开关关（默认）同 W1/W2 序列字节结果与开关开逐字节一致且 `nativeCrossWrites==0`、`NATIVE_SERVED_WRITES` 不增（证 oracle 路径未改） |
| W8 | `testByteMappedSplitThenWriteThroughSource()` | 1:1 ByteMapped 块结构 op split（U4 路径）后经源地址 `setBytes` 写（C4 既成能力）；源字节改、映射读一致；映射地址直写仍 W5 显式失败（两面钉死） |

回归集（不新增、须全绿）：`MemBlockDBTest` 37、`MemoryBlockNativeReadTest` 13、`MemoryMapStructureNativeTest` 4、`MemoryBlockRecordDiffTest` 7、`NativeMemoryViewTest` 14、`MappedBlockExplicitFailureTest` 4（设计 §7 清单 :380）。

### 3.2 Rust 无 JVM（新文件 `native/ghidra-native/tests/mem_crossblock_write_no_jvm.rs`，仿 `mem_crossblock_read_no_jvm.rs` 的 `sentinel()/write_at()` 垫片 :134-150）

1. `w0_cross_write_result_is_the_wire_format` — `GnCrossReadResult` 32B/align8/字段偏移复断言 + `gn_mem_put_bytes_at` 符号存在性（链接即证）。
2. `w1_zero_length_write_is_ok_and_never_touches_src` — len=0、src=NULL → rc=0,OK,count=0,end=start。
3. `w1b_argument_gates_precede_any_resolution` — NULL/未对齐 result、len>0 src=NULL → -2；死句柄优先 -1（同 `put_into_checked` :1043-1045 序）。
4. `w2_write_at_missing_address_is_no_bytes` — 块间隙起点 → NO_BYTES,end=起点。
5. `w3_cross_block_write_spans_two_buffer_blocks` — 块尾跨界 2 块全写，OK,count=len，两链字节逐字节；事件队列恰 2 条 BYTES_CHANGED 且地址=各块区间。
6. `w4_block_interior_uninitialized_writes_prefix_then_status4` — 同块 Buffer→Uninit span：前缀落盘（count=N）、status=UNINITIALIZED、end=span 起点、事件仅 1 条（前缀块不另发）。
7. `w5_first_block_uninitialized_is_silent_short_write` — 块首 Uninitialized（image_first_kind）→ OK 短写 count=前块已写（无块时 NO_BYTES）。
8. `w6_mapped_first_and_interior_blocks_are_not_served` — 首块 ByteMapped/BitMapped → NOT_SERVED count=0；第二块 mapped → NOT_SERVED count=首块已写，源链零字节被触。
9. `w7_file_bytes_layered_cross_block_write` — FileBytes(kind4 有 record)尾跨至 Buffer 块：layered 预填+改写逐字节、original 不变、`file_bytes_hits` 写侧不变（计数不漂移）。
10. `w8_file_bytes_live_and_unrouted_refusals` — kind6 无 record → NOT_SERVED（非 INTERNAL）；kind5 Unrouted → NOT_SERVED；两者均零字节写入被拒 span。
11. `w9_unavailable_chain_is_internal_with_prefix_kept` — 第二块链置 unavailable → status=INTERNAL（rc=0）、count=首块已写、`gn_last_error` 非空、事件仅首块。
12. `w10_three_blocks_and_unsigned_high_address_write` — 三块连续写 + unsigned 空间高地址（`0xffff...` 邻域，signed 表示负数）写 OK，end_addr 回绕语义与读 r10c/r10d 对齐。

红定义：上述 12 例在导出缺失时链接失败即红；在仅单块 `gn_mem_put_into` 循环拼装下 w5/w6 的 count 前缀语义与 w4 前缀落盘必红（设计要求钉死）。绿：全部通过 + 既有 `mem_crossblock_read_no_jvm`(10)、`mem_file_bytes_layered_no_jvm`(9)、`mem_file_bytes_live_no_jvm`(9)、`mem_struct_no_jvm`(9) 不变（设计 §C2e 无 JVM 证据要求 `mem_file_bytes_layered` 扩展跨块写——以新文件承载更干净，避免改动已签核测试断言）。

## 4. Docs/ABI 同步清单（按序执行，C2d bump 未落时与之合并一次）

1. `native/ghidra-native/include/ghidra_native_db.h`：`gn_mem_get_bytes_at` 段之后（:2198-2199 后）append-only 新增 `gn_mem_put_bytes_at` 声明 + `GN_CROSS_WRITE_*` 五宏及语义注释（仿 :2176-2191）；零既有结构体/宏值改动。
2. `native/ghidra-native/src/lib.rs`：`GN_ABI_VERSION:52` `0x0001_0003 → 0x0001_0004`（若 C2d 壳单元先 bump 则此步已完成、跳过；以工作树为准，勿重复 bump）；文档注释同步 minor 说明。
3. `native/ghidra-native/src/db/ffi_mem.rs`：新增 `GN_CROSS_WRITE_*` 常量、`cross_write_checked`、`write_block_into`；`WriteTarget/plan_write/put_spans/emit_bytes_changed` 零签名改动。
4. `Ghidra/Framework/Db/src/main/java/db/NativeMemoryView.java`：`EXPECTED_MINOR:103` `3 → 4`；新增 `GN_CROSS_WRITE_*` 常量（紧随 :266 之后）、`memPutBytesAt` 绑定（仿 `memGetBytesAt` :591）、`putBytesAt(manager, spaceId, startOffset, src, srcOff, size)` wrapper（仿 `getBytesAt` :1549-1589，方向反置 + count 校验 `count<0||count>size→failLocally`）。
5. DLL：`cargo build --offline --release` 后按既有流程替换（`check-header-exports.ps1` 在未替换旧 DLL 时仍按源码文本计数 PASS——但 Java 加载精确 minor 比较 (:698-701) 将拒旧 DLL，顺序必须是 Rust→编 DLL→Java，见 §5）。
6. 基线计数：`docs/programdb/tools/check-header-exports.ps1` 现基线 298（设计 :286），新增 1 导出后为 **299**；脚本输出 `declarations=299 exports=299`；closeout-spec/设计文档基线注同步（实现单元 CONTRACT.md 明记 298→299 与 bump 合并批次）。
7. `EXPECTED_MINOR` 保持精确比较（:698），不要放宽为范围比较——放宽即破坏 DA187 D-1 方案 A 的机械可判性。
8. DA187 D-1 记录：本单元新增导出 + 复用结果结构 = 方案 A 的最小形态（零结构体变更、status 纯宏追加、kind 零新增）；C2d 的 kind6 与本单元导出共用同一次 minor bump `0x0001_0004`（设计 :353）。

## 5. 风险 / 排序陷阱 / 与 C2d 在飞壳接线的冲突

- **头号冲突（文件热区）**：`MemoryBlockDB.java`（`buildNativeImage`/`pushNativeImage`/`getNativeSegments` 调用点）、`FileBytesSubMemoryBlock.java:64-97`（`getNativeSegments`）、`MemoryMapDB.java` 的 `getBytes` 快路与 `ensureNativeReadImages` 正在被 C2d 壳单元改动（CONTRACT.md §6 步骤 1-3）。C2e 必须在 C2d 壳合入后动工。C2e 唯一新增壳写面 `ensureNativeWriteImages` 依赖 C2d 的 kind6 segments，且 **`gn_mem_attach` 清空 `file_bytes_chains` 记录**（CONTRACT.md §6.3）——`ensureNativeWriteImages` 必须在 attach 后重推 `gn_mem_set_file_bytes_chains`（或复用 `pushNativeFileBytesChains` 若其在 attach 后自动重推；须与 C2d 实现核对契约），否则 kind4/6 写全数 NOT_SERVED。
- **顺序陷阱**：同一次 bump 内 Rust 导出（299）→ 头文件 → DLL 重建 → `EXPECTED_MINOR=4` 的 Java 代码 → Java 测试运行；任何一步与旧 DLL/旧 Java 混跑，`NativeMemoryView` 加载门 (:698) 直接拒绝或 `bind` 缺符号——中途状态不可测，须一次性合入并整跑四元组。
- **部分写偏差**：§1.3 单趟语义使"第二块缺失/mapped"成为"已写前缀+异常"，与 oracle 预扫描"零写+异常"不同。事件/脏标记已按前缀交付（§2.2）；此偏差须 owner 在 C2e CONTRACT 签认（设计 §C2e 风险 :280 已预告"-13 部分写后事件已入队"--本设计将其推广到 NOT_SERVED/UNINITIALIZED 前缀，口径须一致登记）。
- **计数/事件双投**：内核逐块发事件 + 壳层若再 `fireBytesChanged` 即重复通知（程序事件翻倍 + codeManager 双失效）。快路成功/部分成功后只允许 `dispatchNativeEvents()` 一次；单块路径的 `nativeServed` 布尔分流须随写循环一并删除，防残留半套。
- **`checkMemoryWrite` 覆盖面**：快路跳过逐块 `putBytes(Address)` 后，指令重叠检查由 `ensureNativeWriteImages` 同遍历补齐（§2.2）；若漏做，非首块上的指令区写将绕过检查——写进测试 W8 的负向断言（动态指令区跨块写须抛）。
- **closeout-spec 约束**：`t1-ls1-closeout-spec.md` 未点名 C2e（无匹配），仅约束面为 header 298 基线（:6/:25/:126，本单元使其变 299 并同步）与"不翻默认开关"边界（设计 :367，`nativeMemEnabled` 默认 `"false"`（`MemoryMapDB.java:316` 采样默认）不变）；C2f 薄壳门禁（`check-thin-shell-mem.ps1`，设计 :284-286）将在 C2e 后要求产品侧写分发为零——删除点须留注释锚点便于门禁识别 switch-off oracle 例外（白名单 D-4）。
- **读侧对称性风险**：写快路的门禁镜像读侧时须逐条对照 `getBytes:1850-1891`，尤其 `size<=0` 早退（写侧 size==0 且 source 非法时 oracle 走 Java 抛 NPE/AIOOBE 的顺序差）与 `dest` 参数窗回 Java——写侧对应 `source/sIndex` 窗口，本设计已定回 Java 一次。

# code-M3 剩余三条：mem 就绪后的接口与验收规格

**日期**：2026-12-11　**状态**：规格，**无实现、无占位代码**　**适用**：M3-5 / M3-6 / M3-7
**前置**：DA119 正式口径（schema 对象留 Java、行体归内核、写唯一走 `gn_table_put`）

本文只定义「mem 交付什么 → code 侧调用什么 → 怎么算通过」。当前无 mem 交付、无 mem 计划，
本片不开工；M3-5 另有契约冲突，见 §0。

## 0. 前置事实（2026-12-11 核对；2026-12-11 后续更新见 DA123）

> **后续（DA123）**：M3-5 已裁决取消出片（选项 B，§1 作废）；mem 片已合入 master（DA113–DA118）
> 且从未计划 `gn_mem_key_*`。M3-6 改走 C 路线：投影由 code 片在 `ffi_mem` 代为交付，键区间由
> Java 镜像推送附带、内核不做键算术（§2.2 已修订）。M3-7 按 DA124 收口为「回调入口留 Java」。

- `LS-1`（mem）的 M3 已于 2026-12-08 按 DA79 收口；`l2-slice-memory.md:97` 原「M3 未开工」
  是过时表述（已更正），不能作为阻塞依据。
- 当前 `l2/mem`（HEAD `c68daae7cd`，工作区干净）没有地址集投影或 `memoryChanged` 事件时机的
  交付或计划；仓库内无 `gn_mem_key_*`、`gn_mem_initialized_*`、`gn_mem_view_*` 符号。
- **M3-5 与契约 §10.1-4 冲突**：该条（2026-12-09 裁定）要求 `AddressMapDB` 的地址键算术留 Java，
  内核不得复制，理由是会形成第二套地址语义；而本文 §1.2 要求 `gn_mem_key_encode/decode`，
  正是该条禁止的能力。冲突已登记为 DA122（待 owner 裁决）；裁决前 M3-5 不开工。
- `memoryChanged` 在 mem 设计中本就是 Java→code 回调（`l2-slice-memory.md:55`）；M3-7 要下沉的是
  「失效时机」，不是把回调搬进内核。

M3-6/M3-7 的阻塞是事实（无 mem 交付或计划），但原因不再是「mem M3 未开工」。

---

## 1. M3-5 地址键编码所有权【已作废（DA123 选项 B），保留备查，不实施】

### 1.1 现状与缺口

`AddressMapDB` 在 Java 里把 `(spaceID, offset)` 编成 long 键，`code` 表全部以该 long 为键。
Rust 解码只拿到 long，无法自证键的语义；`code` 侧因此保留了一份 `AddressMap` 映射（与 mem 共享）。
把编码归内核，Rust 必须能拿到**与 mem 同一份**地址空间视图。

### 1.2 需要 mem 提供（只读投影；与契约 §10.1-4 冲突，待 DA122 裁决）

> 本节 `gn_mem_key_encode/decode` 与现行契约 §10.1-4「地址键算术留 Java」冲突，仅作为候选方案
> 保留；裁决前不得实现。

| 能力 | 形态 | 说明 |
|---|---|---|
| 地址空间清单 | `gn_mem_space_list(handle, out[], cap, out_n)` → 每项 `{space_id: u32, name: ptr+len, kind: u8, base: u64, unit: u8}` | 顺序必须稳定；`space_id` 与现有 long 键中的段号一致 |
| 段号↔space 映射 | `gn_mem_space_for_segment(handle, seg: u8, out_space: *u32)` | `AddressMapDB` 的段号分配规则（含 default/stack/register 等固定段）由 mem 给出唯一真相 |
| 键编解码 | `gn_mem_key_encode(handle, space_id: u32, offset: u64, out_key: *i64)` / `gn_mem_key_decode(handle, key: i64, out_space: *u32, out_offset: *u64)` | 编码规则随 mem 的地址空间实现走；code 不再参与 |
| 视图代数 | `gn_mem_view_generation(handle, out_gen: *u64)` | 地址空间增删/改基址后递增；code 用它判断是否需要重取映射 |

### 1.3 code 侧将改什么

- `NativeCodeAdapter` 的键参数改由 `gn_mem_key_encode` 产出；`CodeManager` 不再直接调用
  `AddressMapDB.encodeAddress` 生成落盘键（对象层仍可用 `Address`）。
- `NativeTableStorage` 的 long 键不解释，原样透传（已如此）。
- 门禁新增：code 包内 `encodeAddress(` 的调用点必须为 0（与 M1 的 `javaPointReads` 同类计数）。

### 1.4 验收判据

1. 对同一工程，`gn_mem_key_encode` 与 `AddressMapDB.encodeAddress` 的键**逐一相等**
   （全空间 × 边界偏移：0、`-1`、`base`、`base+max`、栈/寄存器空间）；
2. `gn_mem_key_decode` 与 `AddressMapDB.decodeAddress` 逐项相等（含不可解码键的失败分类）；
3. 段号分配在同一工程两次打开、Java 建工程 → Rust 读、Rust 写 → Java 读三种走法下完全一致；
4. 交叉打开矩阵（M3-10 的矩阵）在地址键这条上全绿。

---

## 2. M3-6 三路归并下沉

### 2.1 现状与缺口

`CodeUnitRecordIterator` 把「指令树 + 数据树 + `Memory` 地址集」三路归并。前两路已在 native
（`gn_code_*` 迭代），第三路的地址集在 mem，`code` 目前通过 `Memory` 回调取。归并顺序是 O2，
必须由同一内核一次产出，否则 Java 侧仍是第二份顺序语义。

### 2.2 需要 mem 提供（只读投影）

| 能力 | 形态 | 说明 |
|---|---|---|
| 已初始化地址集投影 | `gn_mem_initialized_iter(handle, out_ranges[], cap, out_n, resume: *u64)` | 按 `key_lo` 升序；每项 `{key_lo: i64, key_hi: i64（不含）, space_id: u32, off_lo: u64, off_hi: u64（不含）, perm: u8, block_id: u32}`。**键区间由 Java 在镜像推送时以 `AddressMapDB.encodeAddress` 算好附带，内核只排序/比较、绝不做键算术**（DA123 裁决二） |
| 地址集代次 | `gn_mem_initialized_generation(handle, out_gen: *u64)` | 写内存/改块后递增，供游标失效判断 |

### 2.3 code 侧将改什么

- 新增 `gn_code_unit_merge(handle, cursor: *handle, out: *row)`：内核内部按
  (地址, 类别优先级 指令>数据>地址集) 归并，返回 `{key, kind, protoID|datatypeID, flags}` 或
  `{key, kind=MEMORY, perm}`。
- `CodeUnitRecordIterator` 退化为「取一条内核行 → 造 Java 对象」，不再自己拿三路比较。

### 2.4 验收判据

1. 同工程同起点，内核归并序列与现 Java `CodeUnitRecordIterator` 的 `(address, kind)` 序列
   **逐条相等**（含重叠：同一地址既有指令又有数据、既有数据又在已初始化内存）；
2. 边界：空地址集、单条指令跨块、数据跨块、`end==start` 的删空块、最大地址；
3. 取消/重开游标后从同一位置恢复，序列不变；
4. 性能不低于现路径（记录耗时，不作硬门禁）。

---

## 3. M3-7 `memoryChanged` 失效契约下沉【已按 DA124 降级收口：入口留 Java，不建 subscribe ABI；本节保留规格备查】

### 3.1 现状与缺口

`MemoryMapDB` 写字节后回调 `CodeManager.memoryChanged(addr,end)` → `cache.invalidate()`。
失效的**时机**（事务内/提交后、写前/写后）与范围语义属 mem 的写事件模型；code 只是订阅者。
现在时机语义分散在 Java 回调链上。

### 3.2 需要 mem 提供（事件）

| 能力 | 形态 | 说明 |
|---|---|---|
| 写事件订阅 | `gn_mem_subscribe_writes(handle, cb, user)`，回调 `cb(space_id, start, end, phase, txn)` | `phase ∈ {BEFORE, AFTER}`；`txn` 为事务序号；**禁止**在回调里重入 Rust |
| 事件代次 | `gn_mem_write_generation(handle, out_gen: *u64)` | 供 code 侧校验「没有漏收」 |

### 3.3 code 侧将改什么

- `CodeManager.memoryChanged` 改为只把 `(space,start,end,phase)` 传给内核
  `gn_code_invalidate(range)`（该出口 M1 已存在），Java 不再自己扫缓存；
- 事件到达时若正持有 `CodeUnitCache` 锁，只记 dirty 标记，在事务提交后统一失效（沿用 DA106 的重绑定路径）。

### 3.4 验收判据

1. 写内存后读 code 单元，必须看到新内容（无陈旧缓存），BEFORE/AFTER 两阶段各一条用例；
2. `endTransaction(false)` 回滚后，缓存恢复到写前语义（可读、值正确，`ClosedException` 0 次）；
3. 回调期间不出现 Rust→Java 重入（内核断言 + 用例）；
4. 事件范围语义：跨块写、零长写、越界写各一条，`gn_mem_write_generation` 单调递增。

---

## 4. 接入顺序建议

1. M3-5（纯只读映射，风险最低）→ 2. M3-7（事件订阅，改动面小）→ 3. M3-6（归并，依赖前两者稳定）。
每条接入后再跑一次交叉打开矩阵，M3-10 的矩阵复用为回归。

# Rust 内核 C1：`ChainedBuffer` 下沉计划（草案 v0）

依据 `rust-core-boundary-contract.md` 的 D1–D4 决策。本单元遵循 C1「布局级」定位：
Java 不再自己走页链，`db.ChainedBuffer` 变成 Rust 内核的薄代理；文件字节不变是唯一硬指标。

状态：草案。前置闸口 = 间歇性 `Invalid buffer state`（`create_buffer_view` 复用未加载节点）
修掉并提交；在此之前不动 `ChainedBuffer`。

## 1. 现状盘点

| 侧 | 位置 | 已有能力 |
| --- | --- | --- |
| Rust | `native/ghidra-native/src/db/chained.rs`（54.7 KB） | `new/create/open/open_with_cancel/delete/get/get_byte/put/put_byte`、`read_i32/write_i32`、`decode_node_header`，含单表/索引链布局、XOR 掩码、按需零填充数据节点 |
| Java | `Ghidra/Framework/DB/src/main/java/db/ChainedBuffer.java`（50.7 KB，28 个 public 方法） | 完整实现：`setSize/split/append/fill`、类型化读写、混淆存储、只读、`length` |
| FFI | `src/db/ffi_*.rs` | **未暴露任何 chained 入口**（`ffi_table.rs` 里只有 `chained_buffer_count` 统计字段） |

⇒ 缺口不是「重写布局」，而是「补 4 个结构性操作 + 一整条 FFI 面 + Java 代理」。

## 2. 接口面（Java 28 方法 → 归属）

| Java 方法 | 处理方式 |
| --- | --- |
| 5 个构造器 | 代理：`create/open` 两类 native 入口；`uninitializedDataSource` 走原生填充 |
| `get/put(byte[])`、`get/put(int,int)`、`getByte/putByte` | 原生；新增 `get_into(seg)` 变体供零拷贝直接写段 |
| `getInt/getLong/getShort`、`putInt/putLong/putShort` | 原生（避免 Java 侧组字节） |
| `length/getId` | 原生读缓存字段（不触发页 I/O） |
| `setSize/split/append` | **需先在 Rust 实现**（索引链分配/搬迁），当前完全没有 |
| `fill(int,int,byte)`、`fill(InputStream)` | 原生（按块写，走 view 平面） |
| `delete`、`setReadOnly`、`hasObfuscatedStorage` | 原生/简单代理；混淆开关必须落到原生头字段 |
| `synchronized` | 保留在 Java 代理层（锁粒度=壳），原生不承担 Java 监视器语义 |

## 3. 零拷贝落点

`ChainedBuffer` 是页往返的第二大来源（JFR：`ChainedBuffer.getBytes` 115 样本、字段键迭代器
76、`putFieldKeyRecord` 40、`FieldKeyIterator.hasNext` 27，合计约 12 s / 126 s）。
本轮之后该路径与 `DataBuffer` 视图共用同一条「页在核内、Java 拿段」机制：

1. `gn_chained_get_into(ch, offset, seg, len)`：核内定位页后直接 `copy_from_slice` 到段，
   或在单页范围内直接对段做 `unsafe` 视图（M1 只做前者，先把页往返消掉）。
2. `gn_chained_put_into(ch, offset, seg, len)`：源在 Java 段里，核内逐页写入。

## 4. 里程碑

- **M1**（核心价值）：FFI `create/open/close/get/get_into/put/put_into/get_byte/put_byte/delete/length`
  + Java 代理（`setSize/split/append/fill` 暂时保留 Java 实现，通过代理读写）。验收：差分测试
  + 受控计时（目标：把 zero-copy 相对 Java 的 +8.4 s 再压 5 s 以上）。
- **M2**：`setSize/split/append/fill` 下沉，Java 侧只剩转发。
- **M3**：随机操作序列差分（含混淆开/关、只读、跨 checkpoint 删除），逐字节比对 `.gbf`。

## 5. 风险与对策

| 风险 | 对策 |
| --- | --- |
| 索引链结构性操作语义错（`split` 边界、`append` 复用） | 先写 Rust 单测复刻 Java 行为，再上差分 |
| 惰性零填充时机变化 → 文件字节差异 | 差分测试必须比对**中间态**文件（契约 O1） |
| 混淆存储（XOR 掩码 + 每节点重置） | 掩码逻辑留在核内，Java 不再持有掩码状态 |
| `synchronized` 语义 | 锁只留在壳；原生入口声明为「调用方需串行」 |
| 事务/undo 介入 | `ChainedBuffer` 的写入必须经 `Bm` 的 checkpoint 记账，不许旁路 |

## 6. 不做的事

- 不引入开关（用户明确拒绝补丁式开关）；下发即默认，回退靠 revert。
- 不改变 `ChainedBuffer` 公共 API 的签名与异常类型（契约 §1）。
- 不在本单元动 `Table`/索引表（那是 C2）。

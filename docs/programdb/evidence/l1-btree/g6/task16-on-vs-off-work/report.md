# Task 16：ON 相比 OFF 到底多做/少做了什么（只测不改）

日期：2026-12-01
性质：测量与对账。未改任何产品代码。
构建：P1（镜像缓存）+ P2（命中零复制）之后的当前 worktree；ON/OFF 用同一份
`DB.jar` / `ghidra_native.dll`，只切 `-Dghidra.db.nativeTable.enabled`（`-Mode on/off`）。

产物：
- 干净 3 对：`build/q1-wave/{off1,on1,off2,on2,off3,on3}`
- 插桩 1 对：`build/q1-wave/{diag-off,diag-on}`
- JFR 1 对：`build/q1-wave/{jfr-off,jfr-on}`，导出在 `build/q1-wave/*.txt`
- 进程 CPU/IO 1 对：`build/q1-io/{iooff1,ioon1}`
- 运行日志：`build/q1-measure.log`

---

## 0 结论摘要

1. **`table.get` 463,602 vs 493,806 是统计口径差异，不是执行路径差异。** 差值 32,600 正好等于
   `Table.getRecord(Field)` 的调用数：Java 路径下它委托给被插桩的 `getRecord(long)`（计入
   `table.get`），native 路径下它直接调 `storage.get`（只计入 `native.get`）。本构建精确对账
   （§1.3）：`native.get 576,150 = 462,428 + 32,600 + 81,122`，恰好是
   “逻辑长键 get + Field 重载口径差 + 索引前置读”三项。
2. **但 ON 确实比 OFF 多做 81,122 次点查（+16.4%）**：`putNativeRecord` / `deleteNativeRecord`
   在建索引表上先 `storage.get(key)` 取旧记录喂回调；Java 路径直接复用已经打开的叶节点，不重查。
   实测代价：`table.put` root 内的 `ffi.get` **421.5 ms** + `record.decode` 7.3 ms。
3. **当前墙钟差 11.03 s（中位），不是 15 s。** 干净 3 对：OFF 35.245 / 33.299 / 35.279，
   ON 46.279 / 45.363 / 46.292；Δ = 11.034 / 12.064 / 11.013 s。**OFF 离散度（极差）1.980 s**
   作为本轮阈值；Δ 中位 11.034 s ≫ 1.980 s，可分辨。
4. **差值的 CPU 事实：ON 多烧 23.15 CPU 秒（+39%），而文件 I/O 不增反减。**
   进程 CPU：OFF 58.91 s（user 52.02 + kernel 6.89），ON 82.06 s（user 74.29 + kernel 7.77）；
   读 148.7 → 91.4 MB，写 32.2 → 33.1 MB，读写次数 169,192 → 155,158。所以这 11 s
   既不是 I/O 等待，也不是 GC（+0.39 s），是 native 侧多执行的 CPU。
5. **GC 代价是实打实测到的，但只有 +0.39 s**：暂停 35 次/616.6 ms → 65 次/1,007.4 ms，
   两侧都没有 Full GC。
6. **Java 侧分配 +3.62 GB（3.380 → 6.997 GB，+107%），其中 3.87 GB 来自 `NativeRecordIterator`
   的页缓冲**（构造时 4 KiB `byte[]` + 三个数组；`ensurePageCapacity` 再增长；`Arrays.copyOf`）。
   这部分对墙钟的可计价后果就是第 5 条的 +0.39 s。
7. **未归因 2.34 s（占 diag 对墙钟差 18%）**；按干净对（11.03 s）衡量，槽位可归因 10.67 s
   已覆盖 97%。泄漏候选见 §6，不假装能加总。

---

## 1 工作量等价性（最优先项）

### 1.1 两个数从哪来

`463,602`（ON）/ `493,806`（OFF）来自 `build/wave4/phase0e-on1`、`phase0e-off1`，
是**旧构建、单对**的 mode on/off 运行，全仓只有这两份日志含这两个值。`build/p2-wave/*`
是 cache ON/OFF（两侧都是 native 表），不是 mode on/off，不能用它回答这个问题。

### 1.2 跨轮一致性（同一构建内的 mode on/off）

| 轮次 | OFF `table.get` | ON `table.get` | 差 |
|---|---:|---:|---:|
| phase0 | 489,846 / 495,294 | 463,959 / 468,417 | ~+2.6 万 |
| phase0b（3 对） | 489,553 / 488,435 / 495,170 | 467,562 / 462,365 / 467,225 | +2.2~3.2 万 |
| phase0c（3 对） | 492,936 / 492,437 / 487,392 | 469,302 / 468,816 / 461,767 | +2.0~3.1 万 |
| phase0d（3 对） | 480,636 / 491,186 / 495,003 | 464,203 / 463,712 / 465,983 | +1.5~3.1 万 |
| **本轮 diag** | **495,028** | **462,428** | **+32,600** |

差是**系统性**的（不是噪声），且方向恒定：OFF 多。写入侧则完全相等：
`table.put` 29 次运行全部 = 406,744，`table.delete` 全部 = 7,705。

### 1.3 差值来源（代码级对账）

`Table.getRecord(Field)`（[Table.java:1001-1026](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/Table.java#L1001-L1026)）：

```java
TableStorage storage = getNativeStorage();
if (storage != null) {
    return storage.get(longKey(key));      // native：只进 native.get
}
...
if (key instanceof LongField) {
    return getRecord(key.getLongValue());  // Java：进被插桩的 getRecord(long)
}
```

`getRecord(long)` 在入口 `ResidualDiag.enter(T_GET)`；`getRecord(Field)` 没有。
所以同一批 Field-key 调用在 OFF 里被记成 `table.get`，在 ON 里被记成 `native.get`。

本轮 diag 对（同一份数据、同一个脚本）的精确加总：

```
native.get 576,150
  = 462,428   Table.getRecord(long)          （两侧逻辑等价）
  +  32,600   Table.getRecord(Field)          （OFF 记 table.get，ON 记 native.get）
  +  81,122   索引表写/删前取旧记录            （Java 路径没有这一步）
OFF table.get 495,028 = 462,428 + 32,600      ✅ 与上式前两项完全相等
```

`table.has` 同样有 2,266（0.6%）的差（`hasRecord(Field)` 只在 Java 分支委托给被插桩的
`hasRecord(long)`），本轮未能逐项拆干净，但量级不影响任何结论。

### 1.4 真正“多做”的那 81,122 次

[Table.java:1294-1322](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/Table.java#L1294-L1322)：

```java
if (isIndexed) {
    DBRecord oldRecord = storage.get(recKey);   // 一次完整点查 + 一次记录物化
    if (oldRecord != null) updatedRecord(oldRecord, record);
    else                   insertedRecord(record);
}
```

Java 路径 `putLongKeyRecord` 是 `leaf.putRecord(record, isIndexed ? this : null)`，
旧记录就在手里那个叶节点里，不需要再走一遍树。`deleteNativeRecord` 同理。

代价（`table.put` root 内，diag ON）：`ffi.get` **421.5 ms**、`record.decode` **7.3 ms**。
占本轮可归因差（10.67 s）的 4.0%。

**结论：工作量等价性成立的是“逻辑调用集”；`table.get` 的 3.26 万差是口径，
`native.get` 的 8.11 万多是 ON 侧真实多做的索引前置读。两者必须分开看，
直接拿 `table.get` 的两个数相减会同时把口径差和真实多做的量混在一起。**

---

## 2 墙钟与阈值（当前构建）

| 对 | OFF（s） | ON（s） | Δ（s） |
|---|---:|---:|---:|
| 1 | 35.245 | 46.279 | 11.034 |
| 2 | 33.299 | 45.363 | 12.064 |
| 3 | 35.279 | 46.292 | 11.013 |
| 中位 | **35.245** | **46.279** | **11.034** |

- **OFF 极差 = 1.980 s**（本轮阈值）。ON 极差 0.929 s。
- 另一轮（带 residualDiag）：OFF 34.310、ON 47.325，Δ 13.015 s。
- JFR 轮（失真，不作墙钟）：OFF 33.264、ON 47.454。
- 进程 CPU/IO 轮：OFF 35.385、ON 47.466，Δ 12.081 s。

旧数据对照：phase0d 干净三对 Δ 中位 14.090 s，本轮 11.034 s。**期间除 P1/P2 还有迭代器
（F1 in-place reverse / DA61 anchored open）改动，所以这 3 s 的缩小不能单独归给 P2；
P2 单独（cache on vs off）仍然不可分辨**——这与“拿掉 43 GB 整页拷贝墙钟无反应”一致，
因为那 43 GB 本就不是关键路径。

---

## 3 槽位对账（diag 对，root 级 self，非重叠，单位 ms）

| root | OFF | ON | Δ | 占 10.67 s |
|---|---:|---:|---:|---:|
| iter.next（含 first/step/页内 decode） | 387.9 | 3,860.4 | **+3,472.5** | 32.5% |
| table.put（root） | 823.2 | 3,786.8 | **+2,963.6** | 27.8% |
| buffer.get + release（iterator 路径，root） | 214.0 | 2,161.0 | **+1,947.0** | 18.2% |
| table.get | 769.6 | 2,060.9 | **+1,291.2** | 12.1% |
| table.has | 262.4 | 824.1 | +561.7 | 5.3% |
| db.close | 24.9 | 220.2 | +195.4 | 1.8% |
| native.get（root，getRecordAt* 走迭代器） | 0 | 134.8 | +134.8 | 1.3% |
| table.delete | 31.3 | 128.7 | +97.4 | 0.9% |
| 其余（tx/record.decode/size） | 2.3 | 9.7 | +7.4 | 0.1% |
| **可归因合计** | **2,515.6** | **13,186.7** | **10,671.0** | **100%** |

对账：

```
diag 对墙钟差        13,015 ms
槽位可归因合计        10,671 ms
未归因                 2,344 ms（18%）
```

干净对的墙钟差只有 11,034 ms，而插桩本身对 ON 的抬高（+1.05 s）大于对 OFF
（−0.94 s），所以 13,015 这个父数本身偏大；以干净对为父，可归因 10,671 ms 覆盖 97%。

### 3.1 三个大头内部构成

`iter.next`（ON 3,860.4 ms）：`iter.first` 1,630.0（532,733 次，3.06 µs/次）+
`iter.step` 1,961.0（834,767 次，2.35 µs/次）+ `iter.next` self 145.8 + `record.decode` 115.2 + buffer 6.6。
OFF 同三项：86.9 / 125.2 / 147.4（0.16 / 0.15 µs/次）。**每个迭代器 ON 付 1 次
native 打开（≈3 µs）+ 页取用（≈2.35 µs/次），OFF 基本是 Java 内的空操作。**

`table.put`（ON 3,786.8 ms）：`ffi.put` 1,533.7（254,165 次，6.03 µs/次）+
`buffer.get` 637.6 + `buffer.release` 540.7 + `native.put` self 168.0 + `ffi.get` 421.5 +
`table.put` self 403.9 + `record.encode` 56.0 + 其它 25.4。
OFF 同项 823.2 ms（`table.put` self 663.1 + buffer 160.0）。

`table.get`（ON 2,060.9 ms）：`ffi.get` 1,622.9（462,428 次，3.51 µs/次）+
`table.get` self 183.4 + `record.decode` 146.2 + `native.get` self 108.4。
OFF 769.6 ms（`table.get` self 493.3 + buffer 276.3）。**FFI 单次 3.51 µs 是 Java
路径整次 get（1.55 µs）的 2.3 倍。**

---

## 4 CPU / I/O / GC / 分配

### 4.1 进程 CPU 与 I/O（Win32_Process 200 ms 轮询取峰值）

| 指标 | OFF | ON | 差 |
|---|---:|---:|---:|
| 墙钟（s） | 35.385 | 47.466 | +12.081 |
| 进程 CPU（s） | **58.91** | **82.06** | **+23.15（+39%）** |
| user / kernel（s） | 52.02 / 6.89 | 74.29 / 7.77 | +22.27 / +0.88 |
| 读字节 / 次数 | 148.7 MB / 102,711 | 91.4 MB / 90,141 | −57.3 MB / −12,570 |
| 写字节 / 次数 | 32.2 MB / 66,481 | 33.1 MB / 65,017 | +0.9 MB / −1,464 |
| 其它操作次数 | 246,986 | 250,898 | +3,912 |

**这是本轮最硬的一条事实：ON 的墙钟多 12.1 s，同时多烧 23.2 CPU 秒，
而文件 I/O 更少。** 差的不是等待，是 native 侧多执行的指令。

按本轮 diag 的 engine 调用计数（get 576,150｜put 254,165｜has 393,359｜delete 7,703｜
open≈532,733｜next≈834,767，合计 **≈2.60 M**）平摊，23.15 CPU 秒 ≈ **8.9 µs/次**。
CPU 秒是跨线程求和（进程平均占用约 1.7 核），所以不能直接当墙钟秒用；但它确定了
“多做的量”落点。

### 4.2 GC（`-Xlog:gc*`）

| 指标 | OFF | ON |
|---|---:|---:|
| 暂停次数 | 35 | **65** |
| 暂停总时长 | 616.6 ms | **1,007.4 ms（+390.8 ms）** |
| Full GC | 0 | 0 |
| GC 后最大占用 | 199 MB | **1,249 MB** |
| 最大堆 | 788 MB | 1,937 MB（`-Xmx2g`） |

> 注：这里的“GC 后占用”是 Young/Mixed GC 之后的**老年代已占用**，不是存活集。
> §4.4 用强制 Full GC 实测：ON 的 1,213 MB 同刻只有 **161 MB 存活**，该条已定位，非泄漏。

两侧都没有 Full GC，也没有 `jdk.ObjectAllocationOutsideTLAB` 事件（该通道无大对象绕过
TLAB 的证据）。**分配多 3.6 GB 的实际回收代价就是 +390.8 ms。**

原先未解释的现象：ON 的 GC 后占用单调爬升到 1,249 MB（OFF 停在 199 MB）。
该项已在 §4.4 定位为 G1 老年代占用（promotion 积压），**不是存活集、不是泄漏**：
同刻强制 Full GC 后仅 161 MB 存活。

### 4.3 Java 分配（JFR `jdk.ObjectAllocationSample`，当前构建同一份录法）

| 分组（按分配点） | OFF | ON |
|---|---:|---:|
| 总采样量 | 3.380 GB | **6.997 GB（+3.617 GB，+107%）** |
| `NativeRecordIterator.<init>` | 0 | **2.283 GB**（byte[] 2.089 + int[] 0.134） |
| `NativeRecordIterator.ensurePageCapacity` | 0 | **1.086 GB**（byte[]） |
| `Arrays.copyOf`（pageKeys/offsets/lengths） | 0 | **0.503 GB**（int[] 0.287 + long[] 0.114） |
| 其它（两侧共有：正则/地址/字段/缓存） | 3.380 GB | 3.125 GB |

分配速率：OFF 102 MB/s、ON 147 MB/s（按各自墙钟）。

`NativeRecordIterator` 的构造分配来自
[NativeTableStorage.java:1291-1296](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java#L1291-L1296)：
每个迭代器固定 `new byte[4096]` + `long[16]` + `int[16]` + `int[16]`。
532,733 次 `iter.first` × 4 KiB ≈ 2.18 GB，与 2.283 GB 吻合。
**OFF 的 Java 迭代器没有这一层，它直接在已被 pin 的节点 `DataBuffer` 上 `record.read`。**

### 4.4 存活集 199 MB → 1,249 MB 的定位（补测，只读）

**结论：不是泄漏，是 G1 老年代占用；一次真正的 Full GC 把 1,517 MB 压回 161 MB。**
§4.2 表里的“GC 后占用”取自 Young/Mixed GC 日志的 `used`，它是**老年代已占用**，
包含已死但尚未被 mixed 回收的对象，不等于存活集。本轮用强制 Full GC 直接测存活集。

证据（`build/q1-wave/hist-on/`，ON，`-Xmx2g`，运行中 `jcmd <pid> GC.class_histogram`，
该命令先做一次 `Pause Full (Heap Inspection Initiated GC)`）：

| 时刻 | Young GC 的 GC 后占用 | Full GC 后占用（真存活） | 存活对象数 |
|---|---:|---:|---:|
| 27.893 s（GC(50)） | 1,213 MB | — | — |
| 28.800 s（GC(51) Full） | — | **161 MB** | 4,844,414 |
| 37.496 s（GC(54) Full） | 328 MB | **221 MB** | 4,838,734 |

即 1,213 MB 的“GC 后占用”里有约 **87% 是不可达垃圾**，Full GC 后只剩 161–221 MB。
JFR 的 6.997 GB 分配对应约 220 MB 存活，**97% 是短命对象**，与 §4.3 的分配画像一致：
ON 的两倍分配（主要为每迭代器 4 KiB 页缓冲 + DBRecord/Field 物化）带来更快的老年代
promotion，而 G1 的 mixed 回收跟不上 promotion 速率，于是 `used` 单调爬升；这不是引用滞留。

**持有链：1.2 GB 没有持有者。** 它没有 GC root 可达路径，属于“已死、等 mixed 回收”的老年代
区域；Full GC 的 `1517M->161M` 就是没有持有者的直接证明。真正存活的那 161–232 MB 按类拆分
（快照 2，共 4,838,734 个对象）是程序模型本身，不是本次新增的部件：
`db.LongField` 826,944 个 / 19.8 MB、`java.lang.String` 393,299 / 9.4 MB、
`db.StringField` 324,397 / 7.8 MB、`[Ldb.Field;` 197,730 / 8.2 MB、`db.DBRecord` 197,593 / 6.3 MB、
`sleigh ConstTpl/VarnodeTpl` 298,300 / 9.0 MB、各类 `*DataType/Function/Parameter DB` 若干 MB；
新增部件只占很小一份：`db.NativeTableStorage$NativeRecordIterator` **11,944 个 / 1.4 MB**
（其页缓冲计入 `[B` 合计 77.4 MB）。

逐项排查（四项嫌疑全部排除，附持有链）：

1. **NodeImageStore（Rust/native 堆，不计入 Java 存活集）**
   - 预算：`DEFAULT_IMAGE_PAGES=1024 × bufferSize`；`JavaBufferMgr.DEFAULT_BUFFER_SIZE=16*1024`
     （[JavaBufferMgr.java:43](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/buffers/JavaBufferMgr.java#L43)）
     ⇒ **16 MiB/表**。本次 51 张 eligible 表 ⇒ 上限约 816 MiB **native**，与 Java 堆无关。
   - 驱逐生效：[node.rs:486-494](file:///D:/prog/github/ghidra-l1btree/native/ghidra-native/src/db/btree/node.rs#L486-L494)
     的 `while used_bytes > budget_bytes` 逐出 LRU，`remove()` 同步扣减 `used_bytes`。
   - 触发序列：本工作负载几乎每张表每次读都在 `begin()` 处命中代数不一致
     （diag：`store_clears=325,415`，其中 `clears_begin=325,415`、`clears_read/write=0`），
     即**缓存主要被一致性规则清空，预算很少成为限制**——但两者都有界。
   - Arc：`get()` 返回的 `Arc<Vec<u8>>` 只被本次操作的 `Node`/`CachedNode` 持有，
     `OpJournal` 在操作结束即 drop（见下条），**没有跨操作持有**；被驱逐的镜像只由
     仍在操作中的 `Node` 通过 `Arc` 续命，操作结束即释放。
2. **OpJournal 引用**：`impl Drop` 调 `abort()`（[node.rs:973-978](file:///D:/prog/github/ghidra-l1btree/native/ghidra-native/src/db/btree/node.rs#L973-L978)），
   `release_all`/`abort` 都先 `std::mem::take(&mut self.nodes)`；错误路径
   `with_node_cache` 显式 `cache.abort()`（[engine.rs:367-383](file:///D:/prog/github/ghidra-l1btree/native/ghidra-native/src/db/btree/engine.rs#L367-L383)）。
   镜像态节点 `pinned=false`，abort 直接跳过（未写过就没发布过），COW 工作副本随 journal 释放。
   **无泄漏路径。**
3. **Engine/Handles static 表**：`open_table` 插入、`dispose_table` 删除；光标 `open_cursor` 插入、
   `close_cursor` 删除（[engine.rs:530-563](file:///D:/prog/github/ghidra-l1btree/native/ghidra-native/src/db/btree/engine.rs#L530-L563)、
   [1493-1502](file:///D:/prog/github/ghidra-l1btree/native/ghidra-native/src/db/btree/engine.rs#L1493-L1502)）。
   本轮 Java 侧存活 `NativeTableStorage` 84 个、`NativeRecordIterator` 11,944 个，
   与“51 张 native 表 + 在途/被弃置迭代器”相符，**没有按表或按操作累积的静态表**。
4. **Java 迭代器与其他 native 资源**：快照 1（24 s）存活 `NativeRecordIterator` 2,171 个，
   快照 2（32 s）11,944 个；全部 `byte[]` 合计 37.7 MB / 77.4 MB。注册表
   `NativeTableStorage.iterators`（[L263](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java#L263)）
   只保留“未耗尽且未 close”的迭代器，耗尽即 `forget()`（[L1466-1484](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java#L1466-L1484)）；
   12k × 4 KiB ≈ 48 MB，与 1.2 GB 差两个数量级。**不存在 30 万级积压**（与 O(n) 删除的耗时约束也一致）。

影响面：这条只影响 GC 代价（§4.2 的 +390.8 ms 暂停、+23.2 CPU 秒），不影响正确性；
`-Xmx2g` 对本工作负载安全（真存活 ≤ ~230 MB）。要让“GC 后占用”回落，不需要 close 任何对象，
只需要一次真正的老年代回收。

**把存活集压回去的验证方式（只读，已实测）**：

```powershell
# 运行中任意时刻；该命令先做 Full GC，再打印存活对象直方图
jcmd <pid> GC.class_histogram
# 或者只触发回收，观察 -Xlog:gc* 里的 "Pause Full ... X->Y"
jcmd <pid> GC.run
```

实测：`GC(51) Pause Full (Heap Inspection Initiated GC) 1517M->161M(540M) 249.545ms`，
之后的 Young GC 占用回落到 200–450 MB 区间。若某天把 suspect 换成“对象仍在”，
同一条命令会显示 Full GC 后仍保留 GB 级——那才是泄漏。

---

## 5 Java 侧与“同一份数据被处理几次”

### 5.1 Java 侧可计价部分（diag ON）

| 项 | 次数 | 总时长 | µs/次 |
|---|---:|---:|---:|
| `record.decode`（DBRecordCodec） | 537,305 | 296.0 ms | 0.55 |
| └ 其中 `table.get` root 内 | — | 146.2 ms | — |
| └ 其中 `iter.next` root 内 | — | 115.2 ms | — |
| `record.encode` | 254,165 | 56.0 ms | 0.22 |
| `native.*` Java 胶水（native − ffi） | — | 599.7 ms | — |
| **合计** | | **≈0.95 s** | |

即 Java 侧的编解码/物化/scratch 胶水一共 0.95 s，占 10.67 s 可归因差的 8.9%。
**不是主体。**

### 5.2 同一份字节在 ON 上被处理几次

| 路径 | Rust 侧 | FFI 边界 | Java 侧 |
|---|---|---|---|
| 点 get | `leaf.body()` 复制 body 进 `Vec`（计入 `body_copies`） | `MemorySegment.copy(out → scratch.bytesSegment)`（[L660-662](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java#L660-L662)） | `DBRecordCodec.decode` 再读一遍 |
| 迭代器取页 | `next_page` 把页内每条记录 body 复制进页（35,377,252 次 / 358.5 MB） | `MemorySegment.copy(page → pageBytes)`（[L1940](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java#L1940)），每页一次 | `decodePage` 逐条校验 offset/length，再逐条 `DBRecordCodec.decode` |
| put | `record.encode` → `MemorySegment.copy(bytes → native plane)`（[L750-756](file:///D:/prog/github/ghidra-l1btree/Ghidra/Framework/DB/src/main/java/db/NativeTableStorage.java#L750-L756)） | | |
| 索引表 put/delete | — | — | 额外一次 `storage.get`（§1.4） |

数量级：`body_copies` 35,377,252 次 / `body_bytes` 358.5 MB（ON）；OFF 的等价项是
`getRecord` 物化 575,451 次 / 14.9 MB。多出的 34.8 M 次、343 MB 复制 =
**每交付一条记录 25.9 次 / 263 B**（页组装时把整页每条 body 都抄一遍，页平均 38.5 条）。
按 358 MB 的 memcpy 量级，这部分本身是亚秒级；它与 §4.3 的页缓冲分配一起，
可计价的后果就是 GC 的 +390.8 ms。

### 5.3 table.put 的 +2.96 s / +7.3 µs 拆解（补测）

**口径。** 407k 次 put 里只有 254,789 次是主表 root put，另 151,955 次是索引表的嵌套
put（两侧计数完全相同）。+2.96 s 摊到 root put 是 **+11.63 µs/次**，摊到全部 407k 次
才是用户说的 **+7.29 µs/次**。

**方法。** 用同一波次、同一工作量的 diag 对（`diag-on` / `diag-off`）的
`RESIDUAL_ROOTSELF root=table.put` 矩阵做父级求和——它只含 Java 槽位，不受 Rust 插桩影响，
且父子相加与 root 总时长**逐纳秒相等**。Rust 内部另用临时计时槽（已还原，见扰动校验）。

ON root put 3,786.78 ms 的完备分解：

| 子槽 | ms | µs/root put | 说明 |
|---|---:|---:|---|
| `ffi.put` | 1,533.74 | 6.020 | 原生主表写入 downcall（内含 engine.put 1,447.2） |
| `buffer.get` | 637.62 | 2.502 | 索引表 Java BufferMgr 取页 |
| `buffer.release` | 540.74 | 2.122 | 索引表 Java BufferMgr 还页 |
| `ffi.get` | 421.54 | 1.654 | **索引表旧记录点查**（OFF 没有这一步） |
| `table.put` self | 403.95 | 1.585 | Java 侧胶水 + 索引回调本身 |
| `native.put` self | 168.00 | 0.659 | 编码前后的 Java 胶水 |
| `record.encode` | 55.95 | 0.220 | |
| `native.get` self | 17.97 | 0.071 | |
| `record.decode` | 7.26 | 0.029 | |
| **合计** | **3,786.78** | **14.862** | 与 root 总时长完全相等 |

OFF root put 823.18 ms = `table.put` self 663.10 + `buffer.get` 84.14 +
`buffer.release` 75.94 + `buffer.size` 0.001，同样精确相等。

**差值逐项（µs / root put）**：`ffi.put +6.020`、`buffer.get +2.172`、
`buffer.release +1.824`、`ffi.get +1.654`、`table.put` self **−1.017**、
`native.put` self `+0.659`、`encode +0.220`、`native.get` self `+0.070`、`decode +0.029`
= **+11.63**。

**OFF 在哪一步省掉了什么**

1. **旧记录不再点查**：OFF 在 `LongKeyRecordNode.putRecord` 里手里就有被替换的旧记录，
   回调直接 `deleteEntry(old)/addEntry(new)`；ON 的 `putNativeRecord` 必须先
   `storage.get(recKey)` 走一次完整下降 + 解码（`ffi.get 1.654 + native.get self 0.070 +
   decode 0.029 = 1.75 µs/root put`，全轮 446.8 ms）。
2. **写入不需要 encode / FFI / 逐页 get-parse-release**：OFF 在已 pin 的 `DataBuffer` 上原地
   改字段，整个事务内 pin 不放；ON 每次操作对每个触及节点做 BufferMgr get → 结构 parse →
   改 → dirty release，store 命中的镜像节点还要先 COW。这一整条 `6.899 µs/root put`
   （ffi.put 6.020 + native glue 0.659 + encode 0.220），其中纯边界税（encode+glue+FFI 包装）
   是 1.22 µs（见下面归类 A）。
3. **索引维护的 Java 缓冲**：两侧索引更新次数相同（嵌套 put 都是 151,955），但 ON 在
   `buffer.get/release` 上多花 `+2.172/+1.824 = +3.996 µs/root put`（全轮 +1,018 ms）。
   全轮 Java BufferMgr 单次 get 是 2.43 µs vs 0.16 µs，但两边调用集合不同，不能直接换算；
   这一项是“同样的活干得更慢”的实测总量，机理见文末“测不出来”。

**engine.put 内部（5.68 µs，比例来自临时插桩，3 次）**

| 段 | 占比 | µs/put | 备注 |
|---|---:|---:|---|
| 节点变更（插入/偏移/分裂/父指针） | 48.3% | 2.74 | COW 也在这一段 |
| `release_all` 脏页释放 | 27.5% | 1.56 | 其中 BufferMgr 还页 17.4% = 0.99 |
| 下降 `cache.get` | 19.5% | 1.11 | BufferMgr 取页 1.7%、结构 parse 3.6%、LRU/store/remember 14.2% |
| 新建节点（分裂） | 1.1% | 0.06 | 全轮仅 791 次 |
| 入口（句柄查找/校验/lock） | 3.6% | 0.20 | |

**COW 是真实的，但不大。** put 路径 store 命中的节点是 `from_shared`，首次写会
`promote_to_owned`：实测 **1.887–1.906 GB / 254,165 = 7.44–7.50 KB/次**（约 115k 次真实
16 KiB 拷贝）。但 `promote_to_owned` 被调用 8.3 M 次（32.6 次/put，绝大多数是已 Owned 的
no-op），计时槽被自身开销淹没，拷贝时间只能按字节估：**≈0.3 µs/put**。

**插桩扰动校验**

- OFF 槽位级离散度（本轮 3 次 `putoff`）：root put 895.40 / 914.01 / 957.20 ms，
  极差 61.80 ms = **6.76%**（这是阈值）。
- 插桩后 `engine.put`：1,667.3 / 1,790.2 / 2,417.6 ms，对未插桩的 1,447.2 ms 是
  +15% / +24% / +67%，**超过阈值 ⇒ 绝对值作废**；只用组内比例（3 次间波动 ≤1.5 pp）。
- 空槽对照：254,165 个空计时槽 12.3–17.0 ms ⇒ **48–67 ns/guard**；每 put 约 7.6 个 guard
  ≈ 0.49 µs/put（占 engine.put 8.6%），不足以解释全部涨幅，其余是机器漂移
  （同一台机连续运行时 engine.put 自身就能从 1.67 s 漂到 2.42 s）。

**归类（µs / root put，三段相加 = 11.63）**

| 桶 | µs | 占比 | 内容 |
|---|---:|---:|---|
| A 边界税 | 1.22 | 10.5% | FFI 包装 0.34 + Java 胶水 0.659 + encode 0.220 |
| B 结构性净增 | 6.42 | 55.2% | engine 写/读/释放 5.68 + 索引旧记录点查 1.75 + ON 胶水 1.585 − OFF 自身下降/原地写/释放 2.603 |
| C 同样的活更慢 | 4.00 | 34.4% | 索引表 Java BufferMgr 的 get+release 差 |

注意 B 里的 −2.603 是**净差**（OFF 的 `table.put` self 全包了它的下降+原地写+释放，无法再拆），
不是说 OFF 的写入免费。按 407k 摊开：**A 0.76 + B 4.02 + C 2.50 ≈ 7.3 µs/次**。

**可消除项对应的设计改动**

1. **索引旧记录点查（0.44 s，1.75 µs/root put）可消除**：让 native put 把被替换的旧记录
   带回来，或把索引回调移进 engine，在叶子里就地回调——这正是 OFF 的做法。
2. **边界税 0.88 µs/root put（≈0.22 s）部分可消除**：encode+整块 copy 改为按字段直写页缓冲，
   需要新的 FFI 形态，收益有限。
3. **engine.put 内部每操作的 get/parse/dirty-release（5.68 µs 的主体）不是“重复工作”**：它是
   “一次操作 = 一取一还”的模型固有权衡；要本质下降只能跨操作持有 pin（事务级缓冲句柄），
   属于结构性改造。
4. **索引表 Java BufferMgr 的 4.0 µs 不能靠设计消除**：先要定位它为什么比 OFF 慢 7.6 倍
   （缓存命中率 vs 环境），现有计数器不足以区分，**这项测不出来**。

---

## 6 对账汇总与泄漏（明确写出）

```
干净对墙钟差                      11,034 ms
槽位可归因（diag 同构测法）        10,671 ms   → 覆盖 97%

其中：iter.next                   3,472 ms（32.5%）  ← 迭代器打开 + 页取用 + 页内 decode
      table.put                   2,964 ms（27.8%）  ← §5.3 拆解：ffi.put 1,534 + buffer.get 553
                                                       + buffer.release 465 + ffi.get 422
                                                       + glue/self −259 + native.get/encode/decode 249
      buffer.get/release(root)    1,947 ms（18.2%）  ← Java BufferMgr（索引表/非 native 表）单次 2.4 µs vs 0.16 µs
      table.get                   1,291 ms（12.1%）
      table.has                     562 ms
      其它                          435 ms
```

**泄漏（对不上、不装作能对上的部分）：**

1. **diag 父数比干净父数大 1,981 ms。** 插桩对 ON 抬高 1.05 s、对 OFF 反而
   −0.94 s，所以“13,015 − 10,671 = 2,344 ms 未归因”里有相当一部分是插桩自身，
   不是被测对象。按干净对被 97% 覆盖，**不需要假设存在大块隐蔽工作。**
2. **GC +390.8 ms 在 diag 轮里没有计入任何槽位**（diag 轮没开 GC 日志）。
3. **DBHandle 打开构造仍未插桩**（`db.tx.start/end/close` 只覆盖事务与关闭），
   对应 `db.close` 的 +195 ms 只是其中一段。
4. **槽位是各线程 wall 的求和，不是关键路径。** 分析线程也会穿这些槽位，
   求和与墙钟不严格可加（phase0d 已记录同一问题）。
5. ~~ON 的 GC 后存活集 199 MB → 1,249 MB 未定位~~ **已在 §4.4 定位：非泄漏。**
   那是 G1 老年代占用（含已死未回收对象）；强制 Full GC 实测 1,517 MB → 161 MB，
   真存活 161–232 MB。NodeImageStore/OpJournal/Handles/Java 迭代器四项均无滞留引用。

---

## 7 与旧结论的关系

- 15 s 这个父数从来不是稳定量：phase0 的两对分别是 9.002 / 17.115 s，
  phase0b 三对 13.922 / 22.151 / 21.201 s，phase0d 干净三对 14.090 s，本轮 11.034 s。
  它是“native 表 vs Java”的总差，且随插桩与环境漂移。
- 本轮把差值落到四个 root 槽位，并给出 CPU/IO/GC 的独立事实：
  **缺口的主体是 native 侧每操作多执行的 CPU（+23.15 CPU 秒，3.07 M 次 engine 调用），
  不是解析三项、不是整页拷贝、不是 GC、不是 I/O。**
- P1 把 parse 次数从 2.73 M 降到 0.82 M、P2 把复制从 44.97 GB 降到 1.77 GiB，
  两者对墙钟都不可分辨——与本轮“CPU 才是差的落点、且解析/复制只占其中一小段”一致。

## 8 本轮不做的事

- 未改任何产品代码。§5.3 的 engine 内部拆解用了 6 个临时计时槽 + 1 个空槽对照，
  只计时、不改算法；测完已还原源码并重建干净 DLL（`putoff*` / `puton*` / `putcow*` 为本轮产物）。
- 全部“多做”都用既有计数器 + 进程级 CPU/IO + JFR 得出。
- 不给“能省多少秒”的预测。§5.3 只回答“多做了什么、量级多大”，换算成秒的只有实测槽位差。

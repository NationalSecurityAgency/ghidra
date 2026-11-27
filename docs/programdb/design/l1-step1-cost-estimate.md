# L1 第 1 步成本估算与范围选项（A1 成本摸底结果）

状态：**已拍板（DA51，用户 m12610）**：第 1 步范围 B（拆 B1/B2/B3）、A4 远程路径 (b) 暂缓、§7 设计建议 1–4 全部采纳。详见 `l1-design.md` §2.2。
依据：用户 m12568 批准的三项摸底（格式+代码量 / 保存签入依赖 / 连同远程路径定范围）。
事实来源：两份只读侦察报告（协调者已抽查关键结论对源码核实）：

- `%TEMP%\l1-cost\FMT.md`（s-cost-fmt，task-9）：磁盘格式逐字节 + 序列化判定 + 代码量 + 人日。
- `%TEMP%\l1-cost\FLOW.md`（s-cost-flow，task-10）：保存/签入依赖图 + 远程 RMI 面 + 范围选项。

仓库 HEAD `2719173665`；下文 file:line 均相对仓库根。本文只做汇总与选项，**不含实现**。

---

## 1. 关键发现（改变成本预期的五条）

1. **没有任何 Java Object Serialization**。四类磁盘结构（change-map / changemap.gbf / ver.{n}.gbf / snapshotA/B.grf）全部是裸字节 big-endian `RandomAccessFile` I/O，经公共 .gbf 容器（`Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java:817-907`）。DB main 全量 grep `ObjectOutputStream|ObjectInputStream` **0 命中**（协调者复核）。唯一 `Externalizable`（`DataBuffer.java:28`）是手写裸字节 wire 协议、仅测试调用，与磁盘无关。**战略文档担心的「Java 序列化协议成本翻倍」在第 1 步不成立。**
2. **.gbf 容器 + 参数表 L0 已在 Rust**（`native/ghidra-native/src/db/gbf.rs` 594 行、`bfile.rs` 1143 行，含参数写入顺序机制 `bfile.rs:532`）。第 1 步增量 = 链结构 + ChainedBuffer 小子集 + 门面接线，不是从零写容器。
3. **change-map 无独立落盘文件**：`ChangeMap.java`（113 行）是纯内存 LSB-first bitmap；落盘载体是 `ChangeMapFile` → `changemap.gbf`（仅 checkout 副本，`db/Database.java:49-50,434-438`），bitmap 存于 ChainedBuffer。「change-map」与「ChangeMap 落盘文件」是同一事物的两层，不存在第三个文件。
4. **核心 7 类共 3458 行**（ChangeMap 113 / ChangeMapFile 286 / VersionFile 609 / VersionFileHandler 272 / RecoveryFile 613 / RecoveryMgr 455 / LocalManagedBufferFile 1110）。
5. **语料无 ver/changemap/snapshot 样本**（ghidra-corpus 只有 db.1.gbf，versioned 存储为空）→ 对拍 fixture 须由 Java 测试生成；现成基线 `VersionFileTest.java`（171 行）、`VersionedLocalBufferFileTest.java`（1280 行）。

## 2. 格式要点与必须逐字保留的 quirk

| 结构 | 载体 | 落盘 | 结构要点 |
|---|---|---|---|
| change-map | `ChangeMap.java:24` | 无（内存 bitmap） | LSB-first；越界 index 视为已改（:98-105） |
| changemap.gbf | `ChangeMapFile.java:32` | checkout 副本 | `~MF.*` 参数（magic `0x73D9A3BC`）；bitmap = ChainedBuffer（**混淆=false**）；spare bits 置 1；close = tmp+rename |
| ver.{n}.gbf | `VersionFile.java:32` + `VersionFileHandler.java:33` | 每次保存一版 | `~VF.*` 参数（magic `0x382D3435`）；Buffer Map 链 8B/条 + Free List 链 4B/条；**链总追加新节点**；Handler 任一时刻只开一个版本文件 |
| snapshotA/B.grf | `RecoveryFile.java:30` + `RecoveryMgr.java:31` | 与源同目录 | `~RF.*` 参数（magic `0x38DE7654`）；链与 VersionFile 同构但**原地复用 next 节点** + 8/4 字节对齐；A/B 轮转、时间戳相同双弃 |

**必须逐字保留（对拍与兼容的硬约束）**：

- RecoveryFile 键名历史遗留：magic 键叫 **`~RF.VersionFile`**、valid 标志键叫 **`~RF.OrigBufCnt`**（`RecoveryFile.java:39,42`，协调者已对源码核实）；RecoveryMgr 的 `CHANGE_SET_REQUIRED_PARM=""` 空串键（`RecoveryMgr.java:38`）。
- 参数写入顺序 = Java Hashtable 迭代序（L0 已有 `setParameterOrder` 机制可复用）；free 链分配序 = IndexProvider 栈序（`IndexProvider.java:71-76`）。
- 异常文案字面量（`"Version file is corrupt - bad free list"` 等，FMT.md ④.6 全清单）。
- VersionFile 追加新链节点 vs RecoveryFile 原地复用——字节级对拍不可混淆。
- tmp+rename 非原子语义（Windows）与 `.bak` 回滚舞步（`LocalManagedBufferFile.java:519-552`）。

## 3. 保存/签入依赖结论（FLOW.md）

- **唯一资格闸门**：`isNativeEligible` 显式排除 `LocalManagedBufferFile`（`BufferMgr.java:251-259`，协调者已核实）。放开它 + 参数/freeList 播种 = 打开/保存周期程序库走 native 的全部前提。
- **native save 数据面已存在**（L0 S3：`BufferMgr.java:1199-1251`）；跨界簿记钩子模式已验证（`nativeBufferWritten`，`LocalManagedBufferFile.java:347-352`）。
- **第 1 步必迁 = ChangeMapFile + ChangeMap + 资格放开**。VersionFile/VersionFileHandler 只服务旧版本重建与 updateFrom 的 mod-map 合并（`LocalManagedBufferFile.java:1056-1108`），可分批。
- **可留 Java 门面**：BufferFileManager 回调、PreSaveTask（后台线程语义最重）、RecoveryMgr 编排、DBChangeSet、VersionFile 写侧钩子。
- **签入快路径与 native 化正交**：`createNewVersion`（`LocalManagedBufferFile.java:563-624`）是纯 buffer 层对拷，不经 BufferMgr/DBHandle。
- **保存 = 压平全部 undo**（`JavaBufferMgr.java:2054-2082` setMaxUndos(0)）；任何换源操作必须等价压平 checkpoint，否则 undo 跨版本错乱。
- **recovery 现状（关键 trade-off）**：native 模式**从不构造 RecoveryMgr**；`BufferMgr.recover` native 分支直接抛 `"L0 native BufferMgr: recovery write is not supported (S4)"`（`BufferMgr.java:1396-1404`，协调者已核实）。L0 里这只影响导入周期/scratchpad（可接受）；**若第 1 步让程序库走 native 而不迁 recovery，程序库将暂时没有崩溃恢复**——必须显式接受或同批迁 recovery。

## 4. 远程路径事实（A4 裁决依据）

- 服务端 GhidraServer 用**本地栈**（`RemoteManagedBufferFileImpl` 包 `LocalManagedBufferFile`）→ 服务端日后可以独立选 native，不受客户端决策牵连。
- 客户端远程源 `ManagedBufferFileAdapter` 非 `LocalBufferFile` → 现行资格下**永远 Java**。
- RMI 面 = **29 个方法**（BufferFileHandle 19 + ManagedBufferFileHandle 10；Remote*Handle 全量重声明）；批量数据走 socket `BlockStreamServer`，不是逐块 RMI。
- **远程打开周期块访问频率未实测**；远程 `getSaveFile` 无 TaskMonitor（`JavaBufferMgr.java:1874-1879`）。
- 选项 (a) upcall：需 ≈29 法回调面 + 频率未知 + 无 monitor，风险高；选项 (b) 划出 native 范围：零新增风险，代价 = `JavaBufferMgr` 因远程客户端适配器路径长存，**L1′ 删除范围收窄为「本地源全 native」**（与 DA50/A2「只删存储层双实现」兼容，需在 l1-design §5 写明）。
- **协调者建议：(b)**。收窄版 (a)（kernel 缓存 + 块流批量 upcall）可作日后研究，不进第 1 步。

## 5. 人日估算（FMT.md ⑤，含 Rust 复刻 + 门面接线 + 对拍）

基准：L0 裸字节 .gbf ≈2–3 天/块；**本批无 Java 序列化、无翻倍**；容器已在 Rust。

| 块 | 人日（区间） | 依据 |
|---|---|---|
| ChangeMap 内存 bitmap | **0.5** | 113 行纯位运算 |
| ChangeMapFile（+ChainedBuffer 子集） | **3**（2.5–3.5） | 容器已有；子集 ~300–400 行当量；tmp+rename；spare bits |
| VersionFile + VersionFileHandler | **3.5**（3–4.5） | 881 行；map/free 链 + 多版本重建 + modmap 合成 |
| RecoveryFile | **2.75**（2–3） | 613 行；原地链更新 + valid/timestamp + 键名 quirk |
| RecoveryMgr + recover 接线 | **3.5**（2.5–4） | A/B 轮转、时间戳选择、checkpoint 集成；DBChangeSet 留 Java |
| **格式层小计（编排留 Java）** | **≈11–15，中位 13** | |
| 可选：LocalManagedBufferFile 全编排（含 PreSaveTask） | +8（5–8） | 线程语义 + save 状态机 + checkin/checkout/merge |
| 可选：DBChangeSet/DBHandle 集成 | +2–3 | 牵动事务层、依赖 L2，**建议第 1 步不做** |

**验证预算口径（DA51 待确认项，协调者核定）**：上表人日**已含每块对拍测试**（FMT.md ⑤ 各块「对拍」列合计 ≈3.9 人日），但**不含全门禁重跑与取证**（G1/G4/G2-sem/G3/G5/G8 全量重跑、E2E 交替跑、证据归档——L0 经验这部分不可省）。故 DA51 的 **+30–50% 验证预算成立、为追加项**：总预算 ≈ **17–20 人日**（中位 13 × 1.3–1.5）。

## 6. 第 1 步范围选项（供拍板）

| 选项 | 内容 | 人日 | 得 | 失/风险 |
|---|---|---|---|---|
| **A 最小** | ChangeMap + ChangeMapFile + 资格放开（save 面复用 S3） | **≈4–5** | 打开/保存周期程序库走 native；签入快路径不受影响 | **程序库崩溃恢复暂时缺失**（native 不构造 RecoveryMgr）——需显式接受 + 响亮 WARN；旧版本打开仍 Java |
| **B 格式层全量（协调者建议）** | A + VersionFile/Handler 读侧 + RecoveryFile/RecoveryMgr | **≈11–15（中位 13）** | 程序库 native 且**崩溃恢复保留**；旧版本打开/merge 也 native；无功能回归 | 工期约为 A 的 3 倍 |
| **C 全编排** | B + LocalManagedBufferFile 编排/PreSaveTask Rust 化 | ≈16–23 | 编排也 native | PreSaveTask 线程语义 + 并发面最重，超出第 1 步必要范围，**不建议** |

共同前提（任何选项）：资格放开 + 参数/freeList 播种 + 保存/换源压平 checkpoint 语义等价 + 按实例三判据验收（l1-design §2.1，DA50/B1）。**DA51 更新**：第 1 步只设功能门禁，G6 留 L1 主体（程序库走 native 会先吃到 L0 buffer 级 +38.5%，性能待 L1 恢复）；生产 native 默认关闭直到 L1 G6 通过；B1 阶段只在测试开关下启用。

## 7. 设计建议（随范围一并确认）

1. **Rust ChainedBuffer 按全格式设计**（节点类型 8/9 + XOR 标志位），不做 ChangeMapFile 专用小子集——L1 主体迁 NodeMgr/表存储时 ChainedBuffer 是重依赖，子集会返工（FMT ⑥.3）。
2. **对拍粒度：语义级做门禁 + 字节级做 fixture 测试**。字节级需复刻参数序/链分配序（成本已含在 §5）；语义级门禁与 DA27（G2-byte 永久废弃）一致，可省 ~20%。fixture 由 Java 测试生成（语料无样本）。
3. **DBChangeSet（changeA/B.grf）留 Java**：同迁 +2–3 天且牵动事务层（L2 范围）。
4. **编排与 PreSaveTask 留 Java**，经门面调 Rust 文件 I/O（FLOW A.3 分类）。
5. 若选 A：recovery 缺失必须写成**显式已知限制**（验收文档 + WARN），并在后续步补 RecoveryFile/Mgr；不得静默。

## 8. 拍板结果（DA51，用户 m12610）

- **第 1 步范围 = B 格式层全量**，拆三个里程碑：**B1** ChangeMap+ChangeMapFile+资格放开（4–5 人日，只在测试开关下启用）→ **B2** RecoveryFile+RecoveryMgr（≈6）→ **B3** VersionFile/Handler 读侧（≈3.5）。B2 先于 B3（崩溃恢复影响每一次打开）。编排/PreSaveTask/DBChangeSet 留 Java。
- **A4 远程路径 = (b) 暂缓**：客户端远程源继续 JavaBufferMgr，L1′ 删除范围收窄为「本地源全 native」；研究项「远程打开周期源读次数」不阻塞。
- **§7 设计建议 1–4 全部采纳**（ChainedBuffer 全格式 / 语义级门禁+字节级 fixture / DBChangeSet 留 Java / 编排留 Java）。
- **验证预算**：+30–50% 追加（§5 口径核定），总 ≈17–20 人日。
- **新增门禁**：G5 加打开周期崩溃恢复用例 + 保存/签入/换源中途杀进程用例；G3 补真实 checkout 版本化样本（B3 前置）。
- 不选 A 的理由：native 不构造 RecoveryMgr → 程序库失去崩溃恢复（DA34 同类回归）；A 只作 B1 中间点。
- 里程碑与出口详见 `l1-design.md` §2.2；决策记录 `decision-log.md` DA51。**B1 详细设计可开工。**

## 9. 证据索引

- 格式/代码量/人日：`%TEMP%\l1-cost\FMT.md`（①序列化判定 ②逐字节布局 ③代码量表 ④依赖风险 ⑤人日 ⑥未决）。
- 依赖图/远程面/范围：`%TEMP%\l1-cost\FLOW.md`（A 保存签入 B 远程 C 范围）。
- 协调者抽查核实：DB main 序列化 grep=0；`RecoveryFile.java:39,42` 键名 quirk；`BufferMgr.java:251-259` 资格闸门；`BufferMgr.java:1396-1404` recovery 抛错。
- 语料字节抽查：`D:\prog\github\ghidra-corpus\cp-headless-proj\CPProj.rep\idata\00\~00000000.db\db.1.gbf` 头与 §2.0 布局吻合（magic/blockSize 16384/188 块）；`versioned\~index.dat` 是文本索引不是 change-map。

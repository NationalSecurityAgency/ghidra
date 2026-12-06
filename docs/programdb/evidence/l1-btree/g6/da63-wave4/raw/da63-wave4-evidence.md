# DA63 wave-4 证据（2026-12-02）

口径：不动 L2、不放宽阈值、不改产品语义。探针测完即删。

## 1. 写路径 pin 计数（临时探针，已删除）

运行：`pin-run`，Mode=on，wall 46.408 s，B1_RESULT PASS、B1_FUNCTIONAL 三项 true、B1_NATIVE_TABLES OK。
探针只在该线程处于 `put_body_observed_in` 期间计数；落盘于 `pin-probe.txt`（按表 close/dispose 追加，取最后快照）。

| 计数 | 值 | 每次 put |
|---|---:|---:|
| puts | 254165 | 1 |
| gets | 475367 | 1.870 |
| node-map hits | 804 | 0.003 |
| image hits | 207491 | 0.816 |
| ├ internal | 65096 | 0.256 |
| └ leaf | 142395 | 0.560 |
| misses（=真实 pin） | 267072 | 1.0505 |
| ├ internal | 155303 | 0.611 |
| ├ leaf | 111769 | 0.440 |
| └ other | 0 | 0 |

release_all（put 内）：

| 类别 | 次数 |
|---|---:|
| pinned clean internal | 154845 |
| pinned dirty internal | 501 |
| pinned clean leaf | 0 |
| pinned dirty leaf | 112517 |
| unpinned（image-backed） | 207491 |
| deleted | 0 |

内部页 pin 的干净率 = 154845 / 155303 = **99.71%**；dirty internal 只占 0.32%（501 次，分裂传播）。
内部页 miss 的 id 分布：**distinct=35**（整棵树只有 35 个内部页），35 个全部 >10 次，最大 20724 次，没有 1 次/2–10 次的条目。

结论：
- 写路径每次 put 真实 pin 1.0505 次，其中 0.611 次是内部页，且 99.71% 以 clean 归还——即"重复 pin 干净内部页"成立。
- 若补插 clean 内部页镜像（并在写提交的 touched 驱逐中豁免版本未变的 clean 内部页），每次 put 少 0.609 次 pin+release（占全部 miss pin 的 58.1%），image 命中率由 43.7% 升到 76.3%。
- 内存代价：35 页 × 4096 B = **140 KiB/表**（另有 Arc/HashMap 头 ~7 KiB）；现有 image budget 为 1024 页 / 4 MiB，占比 3.4%。
- 正确性前提：501 次 dirty internal release 会 bump page version，scoped 校验会拒绝旧镜像；clean release 不改版本，镜像可继续服务。
- 不把 pin 次数折算成秒：单次 pin 成本未测到（见 §2 证据边界），只报操作次数与内存。

探针已删除，`cargo build --release` 重新通过（Finished 7.81 s），主仓运行时 DLL/JAR 已恢复原始哈希（DLL 4FC2B280…、DB.jar C345E8A1…、SoftwareModeling.jar 2E1C75B4…）。

## 2. native 帧（ETW 与等价非管理员方案）

### 2.1 工具可用性
- 非管理员 `wpr -start CPU`：失败 0xc5585011；`whoami` 为 Medium。提权后 WPR 可启动（High），"recording is in progress"。
- `xperf`（WPT 10.0.26100）以 `PROC_THREAD+LOADER+PROFILE+CSWITCH`、`-stackwalk Profile+CSwitch` 采集：
  OFF wall 44.315 s、ON wall 62.569 s（跟踪本身使墙钟 +37%/+44%，不得用于计时结论）。
- 分析 `-a profile -detail -symbols`；符号要求 `_NT_SYMCACHE_PATH` 指向**已存在**目录（空串会让 symcache 解码静默失败）；`symcachegen -pdb` 证明 PDB 可读。

### 2.2 模块级 on-CPU（java.exe 采样权重）
weight 单位 1000=1 ms 样本；每墙钟秒采样率 OFF 1802/s、ON 1789/s（≈恒定）——说明 ETW 采样量随墙钟增长，这一点与 JFR 方法采样不同。

| 模块 | OFF | ON |
|---|---:|---:|
| jvm.dll | 46.07 M | 61.15 M |
| "Unknown"（JIT 代码区） | 19.44 M | 27.37 M |
| ntoskrnl.exe | 6.95 M | 7.73 M |
| ghidra_native.dll | 0 | 4.15 M |
| ntdll.dll | 2.03 M | 3.98 M |
| vcruntime140.dll | 0.98 M | 3.13 M |
| ghidra_disasm.dll | 1.77 M | 1.90 M |
| Ntfs.sys + FLTMGR | 1.26 M | 1.07 M |

### 2.3 本次 ON ETL 的证据边界
该 ETL 里 ghidra_native.dll 的镜像身份是 TimeDateStamp **0x6b09cb95 / SizeOfImage 0x6f000**（= 11/27 的 439808 字节构建），不是当前构建（ts 0x6b0feeb7，1084928 字节）。
用 11/27 的 PDB 生成 symcache 后其 76 个函数名可解析，用当前 PDB 解析不到——证明是镜像不匹配，不是管线坏。
重采被阻断：提权现在停在 `consent.exe`（UAC 无人应答），非管理员无法启动 WPR/xperf。故该 ETL 的 ghidra_native 分桶不能作为当前代码证据。

### 2.4 等价非管理员方案：RIP 叶帧采样（当前构建）
对被采样 Java 进程的 3 个最忙线程做 SuspendThread+GetThreadContext（RIP），2 ms 轮转；离线 dbghelp 解析。
ON 运行确认加载的是当前 1084928 字节 DLL，函数名解析出 `put_body_observed_in`、`open_cursor_in`、`next_page_result` 等 wave-4 符号。

主线程（含 ghidra_native 样本最多的 tid）样本占比：

| 桶 | OFF（n=829） | ON（n=1074） |
|---|---:|---:|
| JIT 代码（地址不在任何模块内） | 43.3% | 37.0% |
| ntdll.dll | 40.7% | 35.1% |
| jvm.dll | 12.9% | 14.7% |
| ghidra_native.dll | 0 | 8.2% |
| vcruntime/ucrt 等 | 1.2% | 4.9% |

ntdll 叶帧（MS 符号服务器解析）：

| 函数 | OFF | ON |
|---|---:|---:|
| NtWaitForSingleObject | 212 (62.9% of ntdll) | 211 (56.0%) |
| RtlSizeHeap | 5 | 25 |
| RtlAllocateHeap | 0 | 5 |
| RtlFreeHeap | 2 | 7 |
| NtOpenFile | 25 | 18 |
| ZwQueryFullAttributesFile | 16 | 12 |
| NtQueryDirectoryFileEx | 14 | 16 |
| NtClose | 12 | 14 |
| NtCreateFile | 9 | 9 |
| NtReadFile | 10 | 6 |

读法：
- engine./ffi./codec 桶 = ghidra_native.dll，占主线程 8.2%（≈4.1–4.5 s，与 JFR native 4.08 s 一致），不是 6.85 s。
- 阻塞没有增加：NtWaitForSingleObject 叶帧 211 vs 212，持平；文件系统调用反而略降；堆操作只有个位数到二十几个样本的差别。
- 因此 6.85 s 不集中在任何帧：它摊在 JIT 编译后的 Java 帧（37%）与 jvm.dll（14.7%）以及等待上。n≈1000 时每桶 1σ≈±3%，把 6.85 s 摊到约 90% 的帧上已低于本方法分辨率，不再给更细的归因。
- GC 的 +0.83 s 仍来自 JFR 暂停事件，ETW 未重复测量。

采样分辨率与限制：RIP 采样只有叶帧、约 20 样本/秒/线程；JIT 代码无符号；off-CPU 只能表现为"停在 ntdll 等待函数"；被调度出让的时间无法区分"等锁/等 IO/被抢占"。

## 3. 门禁可判定性（配对，未加跟踪）

| 轮次 | OFF 极差 | ON 极差 | 配对差均值 | σ_d | 分辨 1.745 s 所需配对 n | MDE@5 | MDE@10 |
|---|---:|---:|---:|---:|---:|---:|---:|
| B（快） | 0.111 | 1.004 | 11.648 | 0.571 | 1 | 0.715 | 0.506 |
| early（快） | 1.057 | 2.005 | 10.911 | 0.861 | 2 | 1.078 | 0.763 |
| slow | 2.071 | 5.088 | 15.137 | 1.922 | 10 | 2.407 | 1.702 |

n = (2.80·σ_d / 1.745)²（双侧 α=0.05、power=0.8）；MDE = 2.80·σ_d/√n。

判定：
- 快状态：OFF 极差 0.111 s，5 对 MDE 0.715 s < 1.745 s → **可判定**。
- slow 状态：OFF 极差 2.071 s 已大于 1.745 s；5 对 MDE 2.407 s → **不可判定**；要压到 1.745 s 需 10 对（MDE 1.702 s），属临界。
- 跟踪运行（ETW）不能用于计时：OFF 32.3→44.3 s、ON 43.4→62.6 s。

## 复核文件
- `pin-probe.txt`（探针计数快照）
- `etw/etw-off.etl`、`etw/etw-on.etl`、`etw/symcache-report.txt`、`etw/etw-on-profile-old.txt`（旧镜像身份与函数解析）
- `rip-on.csv`、`rip-off.csv`、`ntdll-on.symbols.txt`、`ntdll-off.symbols.txt`、`rip-on.symbols.txt`
- `run-etw.ps1`、`rip-sample.ps1`、`sym-ntdll.ps1`（一次性诊断脚本）

## 4. clean 内部页镜像落地（2026-12-02 第二轮）

### 4.1 实现与失效语义
- `OpJournal::release_all` 对 **clean 内部页**（type byte 0、未 dirty、未 deleted）：
  - 若它本次是被 pin 的（来自 `get_buffer`），干净归还后把工作字节 **零拷贝**（`mem::take`）成 `Arc<Vec<u8>>` 交给提交阶段；
  - 若它本来就是 image-backed（unpinned clean），只记 id，不重复插入。
- `with_node_cache` 提交时：
  - scoped 模式：`evict(touched − kept)`，再对 pin 过的 clean 内部页 `insert_versioned(id, image, bm.page_version(id))`。clean 归还不动 page version，所以镜像继续有效；dirty 内部页照常 evict，版本已变，旧镜像不会被服务。
  - 非 scoped 模式：`finish_write(..., touched − kept)` 成功（未 clear）后再 `insert`；整代 mod_count 语义不变。
- 内存上限：沿用现有 `DEFAULT_IMAGE_PAGES = 1024` 张/表（本机镜像长度 16,379 B，最坏 ≈ 16 MiB/表），未新增上限。
- 实测峰值：29 张 / 474,991 B（≈464 KiB/表），远低于上限。

### 4.2 同二进制 A/B 微基准（`GN_IMAGE_OFF` 仅用于本次测量，已随探针删除）

| 运行 | puts | put_ns | µs/put | int_hits | int_misses |
|---|---:|---:|---:|---:|---:|
| off-1 | 254165 | 4.8558 s | 19.10 | 65099 | 155300 |
| off-2 | 254165 | 4.6359 s | 18.24 | 65095 | 155304 |
| on-1 | 254165 | 4.5056 s | 17.73 | 220135 | 264 |
| on-2 | 254161 | 4.2417 s | 16.69 | 220129 | 266 |

- 均值：put 18.67 → 17.21 µs，**−1.46 µs/put**；每轮 put 路径 **−0.372 s（−7.8%）**。
- 内部页 pin：0.611 → 0.00104 次/put，去掉 **155,036 次**（0.610/put，目标 0.609 达成）。
- 内部页 image 命中率：29.54% → **99.88%**（220,132/220,396）。
- on-2 的 puts 少 4 次（254161），四项指纹与字节完全一致，按噪声处理。

### 4.3 同轮交替配对（每模式 5 次，带四项指纹与项目字节）

| 轮 | OFF wall | ON wall | 差 |
|---|---:|---:|---:|
| 1 | 41.467 | 57.484 | 16.017 |
| 2 | 41.381 | 56.488 | 15.107 |
| 3 | 41.300 | 59.490 | 18.190 |
| 4 | 41.374 | 56.507 | 15.133 |
| 5 | 41.397 | 57.514 | 16.117 |

OFF 均值 41.384、极差 **0.167**；ON 均值 57.497、极差 3.002；配对差均值 16.113、σ_d 1.255；
MDE@5 = 2.80·σ_d/√5 = **1.571 s** < 1.745 s（本轮可分辨 1.745 s），n_req(1.745)=5。

正确性：10 次运行四项指纹完全一致 `befa477b1de673c1 / b054479e1bdbd1b7 / d954180ceb11045b / 50091839f66e939e`；
项目字节一致：`.gbf` 合计 **4,390,912**，project 合计 4,392,002；B1_RESULT PASS、B1_FUNCTIONAL 三项 true、B1_NATIVE_TABLES OK。

### 4.4 算术闭合
以 JFR slow 配对（Δwall 12.082 s = Java 主线程 +0.32 + native +4.08 + GC +0.831 + 未归因 6.85）：

- native 全部归零（不可能）：12.082 − 4.08 = **8.002 s**，距 1.745 s 还差 **6.26 s**；
- 再把 GC +0.831 也归零：**7.171 s**，还差 **5.43 s**；
- 本次落地实测只动 put：−0.372 s（同一二进制 A/B），Δ 至多降到 ≈11.71 s，距 1.745 s 差 ≈9.97 s；
- 本轮配对：Δ 16.113 s，native 占主线程 8.2% ≈4.6 s，即使归零仍有 ≈11.5 s。

结论：**1.745 s 门禁在 native 侧不可达**，结构性下限 ≥7.17 s；不再叠加补丁。

# L0 · native 覆盖范围实测（哪些数据库真的走 Rust）

日期：2026-11-27
方法：临时插桩 `BufferMgr` 私有构造器 + `handle()` 计数，跑 headless 后完整回退（`SCOPEPROBE` 计数 0、`git diff` 空、三方 build-id 一致）。两次独立探测：import 周期、open-from-project 周期。

## 1. 结论（一句话）

**native BufferMgr 覆盖的是"瞬态/内存数据库"；工程里保存下来的程序库在被重新打开时走 Java 回退。** 这不是缺陷，是 `isNativeEligible` 的既定边界（Rust 侧没有 change-map），但**必须写进验收口径**，否则"native 已进生产路径"会被误读成"打开工程也用 Rust"。

## 2. 判定依据（`BufferMgr.isNativeEligible`，`BufferMgr.java:251-259`）

| 源对象 | 判定 | 结果 |
|---|---|---|
| `null`（瞬态数据库） | 允许 | native |
| `LocalBufferFile` | 允许 | native |
| `LocalManagedBufferFile` | 禁止 | **Java 回退**（整实例回退，固定 WARN） |

## 3. import 周期的实测分布（`[SCOPEPROBE]`，run 3）

10 个实例：9 个 native + 1 个 Java。

| # | impl | source | 身份（来自构造栈） | handle 调用 |
|---|---|---|---|---|
| 1 | native | `null` | 主程序库（`HeadlessAnalyzer.processFileWithImport` → `ProgramDB.<init>`），瞬态 | 704,669 |
| 2/4/6/8 | native | `null` | 各程序的 `ProgramUserDataDB` | 40 each |
| 3/5/7 | native | `null` | **从 search path 导入的 3 个库程序**（`AbstractLibrarySupportLoader.loadLibraryFromSearchPaths`） | 1,038,018 / 1,853,611 / 1,973,037 |
| 9 | native | `null` | 内置数据类型档案库 `BuiltInDtArchiveDB` | 989 |
| 10 | **Java** | `LocalManagedBufferFile` | 打包 `.gdt` 档案（`windows_vs12_32`，解包到 `packed-db-cache\pdb6C3D73C4`） | 0 |

- 总计 `[L0] nativeBufferMgr downcalls=11140827`；其中 **~87% 来自 3 个库程序**，主程序库约 13%，档案库 <1%。
- 时间线佐证：实例 3–8 在导入结束（`ANALYZING` 之前）就 dispose，≈9.79M/11.14M（88%）发生在 import 阶段。

## 4. open-from-project 周期的实测分布（打开 `%TEMP%\e2e-db4\on` 的 `proj1`）

3 个实例，只有 1 个 Java —— **正是程序库本身**：

```
[SCOPEPROBE] construct id=1 impl=JAVA sourceClass=db.buffers.LocalManagedBufferFile
             path=...\proj1.rep\idata\00\~00000000.db\db.2.gbf handleCalls=0 downcalls=1
[SCOPEPROBE] construct id=2 impl=NATIVE sourceClass=null   (DBHandle.getScratchPad ← SymbolManager.processOldLocalSymbols)
[SCOPEPROBE] construct id=3 impl=NATIVE sourceClass=null   (BuiltInDtArchiveDB)
```

- **程序库的 native downcall = 0**（`handleCalls=0`，`handle()` 从未进入），全部 1,997 次 downcall 来自 scratch-pad 与内置档案库。
- 另一层 native（`NativeBufferBackend`，即 `LocalBufferFile` 文件层）在同一周期里 `downcalls=874`，说明**Java BufferMgr + native 文件层**是可以共存的组合。

## 5. 对目标与验收口径的影响

1. **不能说"打开工程后的缓冲层已经换成 Rust"**。正确表述：
   - 导入/新建周期：BufferMgr 与文件层都 native；
   - 打开已有工程：BufferMgr 是 Java（`LocalManagedBufferFile`），但文件层（`LocalBufferFile`）可以是 native；
   - 版本化/change-map 源（含 Ghidra Server、打包 `.gdt`）整体 Java。
2. **S5（删 `JavaBufferMgr`）不能按原计划做**。要真删，前提是 Rust 侧支持 change-map/版本化，这是 `docs/programdb/decision-log.md` DA25/DA17 判定为"成本翻倍"的方向，不在 L0 范围。S5 因此改为：
   - S5-a：默认开关策略（按可覆盖范围开，不宣称全覆盖）；
   - S5-b：**暂缓拆桥**，把 `JavaBufferMgr` 定位为"change-map 源的长期实现"，在文档里写死这条边界。
3. **步骤 5 MVP 门禁要按"两种周期"分别取证**：import 周期与 open 周期各跑一遍 G2-sem/G3，并显式标注哪些数据库是 Java。
4. **P1 之类的"native 真在跑"证据必须带周期说明**：`downcalls=11,140,827`（import）与 `downcalls=1,997`（open，且程序库 0）是两回事，不能混引。

## 6. 顺带抓到的真缺陷（已另行修复）

open 周期的保存端存在一个 native 文件层缺陷：`LocalBufferFile.renameFile`（`LocalBufferFile.java:749-763`）只在磁盘上改名，没告诉 Rust 句柄，后续 `set_read_only` 按旧路径重开 → `ENOENT (os error 2)`，保存中止、`db.3.gbf` 被删、工程静默留在上一版本。根因与修复见 `docs/programdb/NATIVE-RENAME-FIX.md`（DA31）。这条缺陷只在"Java BufferMgr + native 文件层"组合下出现，正是上面第 5 节第 1 条描述的 open 周期组合——说明两种周期必须都测。
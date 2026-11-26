# L0 步骤 3 端到端验收（Rust `.gbf` 后端接入真实工程）

日期：2026-11-26。范围：`db.buffers.LocalBufferFile` 的 native 双路径（步骤 3b 接线）在**真实 Ghidra 工程**上跑通，并按 `docs/programdb/MVP-REVIEW.md` Q1/Q3 的双断言与降级规则取证据。

## 1. 方法与开关

| 项 | 值 |
|---|---|
| 开关 | `-Dghidra.db.nativeBuffers.enabled=true`（缺省 false） |
| 样本 | `GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`（110592 B，x86-32 PE） |
| 动作 | `analyzeHeadless <projDir> proj1 -import <exe> … -postScript ExportStateScript.java <json>`（全量分析） |
| 导出/比对 | `docs/programdb/tools/ExportStateScript.java` + `docs/programdb/tools/compare-db.ps1`（exit 0/1/2，N1–N5 归一化） |
| JDK | 25.0.5.8，native 侧额外需要 `--enable-native-access=ALL-UNNAMED` |

三次运行（均在临时工程目录，互不污染）：

| 运行 | 开关 | 动作 | 产物 |
|---|---|---|---|
| `off` | native **off** | 导入 + 分析 + 导出 | `%TEMP%\e2e-db2\off\state.json` |
| `on` | native **on** | 导入 + 分析 + 导出 | `%TEMP%\e2e-db2\on\state.json` |
| `off2` | native **off** | 与 `off` 完全相同的第二次运行（确定性对照） | `%TEMP%\e2e-db3\off2\state.json` |
| `jread` | native **off** | **打开 `on` 写出的工程**（`-process … -noanalysis`）+ 导出 | `%TEMP%\e2e-db3\jread\state.json` |

## 2. 门禁证据

### G7-P1：native 真的在跑（启动日志 + downcall 计数）

`on` 运行日志：

```
INFO  L0 native buffers ACTIVE dll=D:\prog\github\ghidra\Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll abi=0x10000   (NativeBufferBackend.java:222)
[L0] nativeBuffers downcalls=13374
```

`off`/`off2`/`jread` 日志中 `[L0]`、`L0 native` 标记数 = **0**。

⇒ P1 成立：native 后端已激活，13,374 次 downcall 不是"被加载但没用"。

### G2-sem：程序状态等价（硬门禁）

`off` vs `on`：

```
[1/7] program       PASS  counts and entries match
[2/7] functions     PASS  counts and entries match
[3/7] symbols       PASS  counts and entries match
[4/7] instructions  PASS  counts and entries match
[5/7] references    PASS  counts and entries match
[6/7] dataTypes     PASS  counts and entries match
[7/7] definedData   PASS  counts and entries match
RESULT: PASS      SECTIONS: 7/7      FIRST_DIFFS: none
```

两侧 `state.json` 均为 475,670 B；函数 86 / 符号 948 / 指令 3045 / 引用 1232 / 数据类型 272 / 定义数据 1094 全部一致。

⇒ G2-sem 成立（native 开关对程序状态不可见）。

### G3（真实工程级）：原版 Java 能读音数据语言写的工程

`jread`（native off）打开 `on` 写出的 `proj1.rep\idata\00\~00000000.db`，与 `on` 的内存导出比对：

```
RESULT: PASS      SECTIONS: 7/7      FIRST_DIFFS: none
```

`jread` 日志无 `[L0]`、无 `unexpected version`、无 `ERROR`。

⇒ G3 成立（不只是双模式驱动里的单文件交叉读，真实工程 DB 也双向兼容）。

### 确定性对照：`off` vs `off2`

```
RESULT: PASS      SECTIONS: 7/7      FIRST_DIFFS: none
```

⇒ 上面三项比对不是"两侧都随机但恰好相同"，纯 Java 两次运行本身也只能给出一致状态。

## 3. 字节级比较：为什么它不能当门禁（实测数据）

同一个 `db.1.gbf`（2,195,456 B，头部 32 B 中 `fileId` 随机）：

| 比较 | 差异字节数 | 首个差异偏移 |
|---|---|---|
| `off` vs `off2`（纯 Java 两次运行） | **27,387** | 8（fileId）之后继续大面积不同 |
| `off` vs `on`（Java vs native） | **19,302** | 8 |

结论：真实工程 `.gbf` 的块分配顺序/内部 ID 在**同一实现两次运行之间**就不稳定，字节级相等无法作为门禁（native 与 Java 的差异量甚至**小于** Java 与自身的差异量）。这实证了 `MVP-REVIEW` Q3 把 G2-byte 降级、只保留 G2-sem 作为硬门禁的判断；字节级等价只在 `LocalBufferFileDualModeTest` 那种受控小文件上成立（见 `docs/programdb/design/l0-step3-wiring.md` §8.2，含空闲链文件）。

## 4. 本次 E2E 抓到并修掉的真实缺陷

### 4.1 `flush()` 返回值丢了语义 → 版本文件被重复创建

首次 `on` 运行日志：

```
ERROR …\proj1.rep\idata\00\~00000000.db: unexpected version created (1), expected version 2   (Database.java:454)
ERROR C:\Users\…\packed-db-cache\pdb6C3D73C4: unexpected version created (1), expected version 2
```

根因（读码确认）：`LocalBufferFile.flush()` 的 native 分支无条件 `return true`，而 Java 分支在 `raf == null || readOnly || temporary` 时 `return false`。`LocalManagedBufferFile.setReadOnly()`（`LocalManagedBufferFile.java:359-382`）用 `if (!flush()) return false;` 做短路，随后**无条件**调用 `super.setReadOnly()` 并 `if (openForUpdate) bfMgr.versionCreated(version, …)`。native 模式下第二次 `setReadOnly()` 没有被 `flush()` 短路 → `versionCreated(1)` 触发两次 → `db.Database.versionCreated`（`Database.java:449-460`）判定版本异常并删文件。

修复（`LocalBufferFile.java` `flush()`）：

```java
if (nativeHandle != 0) {
    // Mirror the Java precondition below exactly: the return value is load-bearing,
    // callers use flush() == false to skip version bookkeeping.
    if (readOnly || temporary || raf == null) {
        return false;
    }
    return true;
}
```

修复后重跑：`on` 日志中 `unexpected version` = 0，`off` vs `on` 仍 7/7 PASS，`jread` 7/7 PASS。

**教训**：native 接线最容易出错的地方不是数据面，而是"返回值/副作用被调用方当作控制流"的边角语义——`flush()` 的布尔值就是一个控制流开关。

### 4.2 构建期 hash 与 os 目录 DLL 可能不一致 → 后端静默禁用

`native/ghidra-native/build.gradle` 原先只把 `copyNativeToModule` 挂到 `:DB:jar` / `:DB:assembleGhidraModule`，而 `:DB:processResources` 会重算 build-id 资源。只跑 `processResources` 时：资源写的是新 hash，`build/os` 里还是旧 DLL → 运行时 build-id 守卫失配 → 打 WARN 后**静默禁用** native（表现为"开关开了但 downcalls=0"）。

修复：`processResources` 同时依赖 `generateNativeBuildIdResource` 与 `copyNativeToModule`，并把 DLL 声明为 inputs。验证：

```
dll   = 3ae8e358ab36f3dff80f7d4f7dcb92c103fc51ce9c5109df0e43d36bb3f79888
props = 3ae8e358ab36f3dff80f7d4f7dcb92c103fc51ce9c5109df0e43d36bb3f79888
EQUAL = True
```

**教训**：`ghidra.db.nativeBuffers.enabled=true` 却不生效时，第一件事是核对 `build/os` 里 DLL 的 sha256 与 `build/resources/main/ghidra_native_build.properties` 是否一致，而不是怀疑解析链。

## 5. 与 MVP 门禁表的对应

| 门禁 | 状态 | 证据位置 |
|---|---|---|
| P1 native 真跑 | ✅ | §2（ACTIVE 日志 + downcalls=13374） |
| P2 扰动可见 | 见 §6 | 临时探针（Rust 写路径注入 1 字节） |
| G2-sem 状态等价 | ✅ | §2 7/7 PASS |
| G2-byte 字节等价 | 已降级（§3 实证） | 仅受控小文件成立 |
| G3 Java 读 native 文件 | ✅ | §2 `jread` 7/7 PASS |
| G5 崩溃恢复 | 未做 | 步骤 4/5 范围 |
| 全模块回归 | ✅ | `:DB:test` BUILD SUCCESSFUL（5m7s，native off） |

## 6. P2：扰动可见性（临时探针，已完整回退）

目的：证明"Rust 写下去的字节能改变 Ghidra 看到的状态"，即 native 不是装饰品。

做法：临时在 `native\ghidra-native\src\db\bfile.rs` 的 `BufferFile::put_buffer` 写盘之后，对指定 index 的首字节做 `^= 0x01`（每行标记 `P2 PROBE`），重建 DLL，跑 native-ON 导入+分析+导出，与 golden 比对；随后删除探针并恢复。

结果：

| 项 | 值 |
|---|---|
| 基线 DLL sha | `3ae8e358ab36f3dff80f7d4f7dcb92c103fc51ce9c5109df0e43d36bb3f79888` |
| 探针 DLL sha | `9659d37cc05d8956562f8c515a5c7f3e91d4f0b048f63ddbd012188325802d93`（已变） |
| 探针比较 | **exit 1 / RESULT: FAIL / SECTIONS: 1/7** |
| 段计数变化 | functions 86→83、symbols 948→934、instructions 3045→2990、references 1232→1223、dataTypes 272→**77**、definedData 1094→1097 |
| 首个差异（节选） | `functions[18] golden=0x40357b\|FUN_0040357b\|…0x403587 … candidate=0x403588\|FUN_00403588\|…0x4035a3` |
| 恢复 DLL sha | `3ae8e358…`（与基线逐字节一致） |
| 恢复后比较 | **exit 0 / RESULT: PASS / 7-7**，`downcalls=13375` |

探针 index 选择事实：单独扰动 `0..14,16` 时导出状态**毫无变化**（这些缓冲在分析过程中被重写、不会被导出路径再读），`index 20` 才产生大幅可见差异；把所有 index 都扰动的诊断版本直接让导入失败（`Unexpected Node Type (8) found, expecting LongKeyNode … AssertException`，446 次 downcall 即中止）。

⇒ P2 成立：native 写路径是权威的，字节经 Rust 落地并决定 Ghidra 的程序状态。

## 7. 探针暴露的构建问题：DLL 构建不可重现

从干净源码重新 `gradlew :DB:jar` 得到的 DLL 与前一次**并非逐字节相同**：差异只有 28 字节，集中在 PE 头 `TimeDateStamp`（offset 0x108）与调试/build-id 字段——即 MSVC 链接时间戳与调试目录。

影响：
- build-id 守卫本身安全（资源与 os 目录 DLL 出自同一次构建，天然一致）；
- 但任何"预期 sha256"写死的检查（验收清单、`verify-native.ps1` 的 SHA256SUMS）在**重新构建后必然失效**，只能用于"同一次构建产物"的一致性校验；
- 本次恢复用的是 `build\native-release\ghidra_native.dll`（即 `3ae8e358…` 的原始产物），再 `-x :ghidra-native:cargoBuild` 只重做复制/资源/打包。

若要真正的可重现构建，需要 `/Brepro`（链接器确定性）或写死时间戳；这不在 L0 范围内，记为后续项。

## 8. 仍开放

1. **步骤 4（BufferMgr）未开始**：`checkpoint()/undo()/redo()` 与 `maxUndos` 仍在 Java；MVP 的 undo 门禁依赖它。
2. **`hasUndoCheckpoints` 等查询接口**目前没有 native 实现，一旦 `BufferMgr` 迁移必须一并设计。
3. `.gbf` 头部 `fileId` 随机 + 块分配顺序不稳定（§3）+ DLL 构建时间戳（§7）：这三者决定了"整文件 sha 相等"不能作为任何门禁。
4. 可重现构建（`/Brepro`）未做。
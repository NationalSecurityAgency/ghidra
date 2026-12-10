# M2 写流量探针 — `File Bytes` 在 npp 导入里的真实写量

读数来自 `BufferMgr.dispose` 的 `L1-B1` 行（`Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:744`），
计数点见 `db/NativeWriteCounters`（`FileBytesAdapterV0.createFileBytes`、`.refresh`、`.deleteFileBytes`）。
同一进程里该行打印多次，以下取最终值。

## 读数（一次 npp 导入，原生路径、非门禁）

| 键 | 值 |
| --- | ---: |
| `fileBytesCreate` | **22** |
| `fileBytesBytes` | **34,177,984**（34 MB） |
| `fileBytesBuffers` | 22 |
| `fileBytesLayered` | 22 |
| `fileBytesRefresh` | **66** |
| `fileBytesInvalidated` | **0** |
| `fileBytesDelete` | **0** |

判读：

- **写是一次性的**：22 个 `File Bytes` 行、34 MB、各 1 个平铺缓冲 + 1 个层化缓冲。导入跑 306–310 s，
  这 22 次写全部发生在导入期，运行时为零。
- **`refresh` 不写**：66 次调用、0 次 invalidate —— 打开项目时逐行比对属性，永远命中"未变"。
- **删除路径无流量**：`deleteFileBytes` 在整个 npp 导入过程中一次未调用，`§3③`（删除是否另有
  `handle.releaseBuffer`）在本文语料上没有可观测的对象。

## 结论

`M2` 的写路径不是热点，也不是"缺了就算不上对等"的能力空洞：它在导入期只发生 22 次，
运行期只读不写。按 `DA68`（`LS-1` `M2`）的先例，**下沉它买不到时间，只会新增 ABI 面与失效路径**。

写路径的判据（建→读→删→读 四步逐字相同、事件面零改动、`refresh()` 语义保持）依然有效，
但它们没有流量来支撑一次实现。因此本片停车在"探针 + 裁定"，不写内核代码。

## 复现

```
Ghidra\RuntimeScripts\support\analyzeHeadless.bat D:\prog\github\ghidra-l2mem\build\write-count-2 p ^
  -import docs\programdb\evidence\l2-mem\corpus\notepad++.exe
```

前置：`gradlew :DB:jar :SoftwareModeling:jar`（headless 走 `build\libs`，不走 `build\classes`；
第一次跑 `write-count-1` 落在旧 jar 上，没有新键，故以 `write-count-2` 为准）。
`headless.txt` 不入库，计数已抄入 `counters.txt`。

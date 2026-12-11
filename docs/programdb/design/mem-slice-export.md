# 内存切片导出（LS-1 M1 判据工具）

状态：实现完成（Task 7）
日期：2026-12-07
上游：`docs/programdb/design/l2-slice-memory-design.md` §5（D7/D9）

---

## 1. 这个工具回答什么

M1 的判据是「同一份程序，native 读路径与 Java 读路径看到的字节完全相同」。工具把一份程序的
内存导出成与运行期无关的 JSON，然后对同一份语料做两次导出：`ghidra.db.nativeMem.enabled`
关一次、开一次，其余设置完全一致。判据是两份导出**归一后逐块相等**。

## 2. 口径：只能走被测路径

- 读字节必须经 `MemoryBlockDB.getBytes(long, byte[], int, int)`（`MemoryBlockDB.java:465`），
  这是生产读路径本身，也是 native 判定的唯一入口（`isNativeReadAvailable()` 之后
  `readNative()`）。
- 禁止 `getData()`：它返回整块副本，绕开 `getBytes` 的分派，等于不测。
- 禁止 `getByte(Address)` / `getBytes(Address,...)`：它们先进 `Memory` 层的地址解析与
  `AddressSet` 查找，规则与块偏移读不同，差异会被这两层掩盖。
- 非数据库块（`MemoryBlock` 接口的其它实现）没有偏移读，回退到地址读并在 JSON 里记
  `blockId=-1`；当前判据语料不出现这种块。

## 3. 导出形状

每块：`blockId`、`name`、`start`、`length`、`initialized`、`subType`、`readable`、
`sha256`（整块）、`head`（前 32 B）、`tail`（后 32 B）、`sources[]`（子块段清单）。

每段：`offset`（相对块首）、`length`、`subType`（持久化类型码，R1：0 BitMapped、
1 ByteMapped、2 Buffer、3 Uninitialized、4 FileBytes）、`first`（前 4 B）、`last`（后 4 B）。

- 整块 `sha256` 覆盖**每一字节**，用 1 MiB 分块读后喂 `MessageDigest`，不整块驻留内存。
- 边界采样（块首尾 32 B、每段首尾 4 B）的理由：读路径在子块边界切换来源，错位、丢字节、
  跨段读错链，最先在边界上显形，而整块 digest 会把一个 8 字节错位摊平到大文件里。
- `subType` 取持久化码而不是字符串：语义以数据库存的整数为准（R1），字符串映射是第二份
  真相，容易与库里的值漂移。

## 4. 不可读与未初始化

未初始化块与读失败统一处理：`getBytes` 抛 `MemoryAccessException`（
`UninitializedSubMemoryBlock` 报 `Attempted to read from uninitialized block`），该块
`readable=false`、`sha256=null`，几何信息与段清单照常导出，计入 `MEMSLICE_UNREADABLE`。

不跳过、不补零。补零会把「读不到」伪装成「读到 0」，正好抹掉 native 与 Java 在未初始化
语义上最可能的差异；跳过则让整块从判据里消失。

## 5. 归一

导出后按 `(start, name)` 排序，去掉 `blockId`，保留 `name/start/length/subType/readable/
sha256/head/tail` 与每段 `offset/length/subType/first/last`，再比较文本。

- 去掉 `blockId`：两次导入是两个独立 project，块记录 id 取决于创建顺序，不是字节语义。
- 显式排序：`getBlocks()` 本身是地址序，但归一不能依赖「两次实现恰好一致」。

## 6. 开关隔离与「真的走了内核」

- 两次运行只差 `-Dghidra.db.nativeMem.enabled`。native buffer manager 开关两次都开
  （`ghidra.db.nativeBufferMgr.enabled=true`、`ghidra.db.nativeManaged.enabled=true`）：
  `MemoryBlockDB.isNativeReadAvailable()` 要求 `getNativeBufferMgrHandle() != 0`，程序库的
  `LocalManagedBufferFile` 只有在 `nativeManaged` 开关下才拿到 native handle。只打开
  `nativeMem` 而关掉另两个，两次运行都不会走内核，判据会假绿。
- 开关状态**不写进 JSON**：它决定「谁读」，不决定「读到什么」，写进去会让两次必然不同。
- 走没走内核由计数证明：`MemoryBlockDB.getNativeServedReads()/getNativeServedBytes()`
  （`readNative` 完整服务 `len` 字节时累加）随脚本输出 `MEMSLICE_NATIVE ... served=N
  nativeBytes=M`。关档必须 `served=0`；开档必须 `served>0`。开档而 `served=0` 即证据作废。

## 7. 命令

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\programdb\tools\run-l1-mem-slice.ps1
```

过程：把工作树构建出的 `DB.jar`、`SoftwareModeling.jar`、`ghidra_native.dll` 换入主仓
`D:\prog\github\ghidra` 的开发态运行位（`finally` 里按哈希还原），对语料做两次
`-import <corpus> -noanalysis -postScript MemSliceExport.java -out <json>`
（各自独立 project，`-deleteProject`），脚本打印：

```
MEMSLICE_NATIVE off|on served=<reads> nativeBytes=<bytes>
MEMSLICE_FALLBACK <n>
MEMSLICE_FILEBYTES_SKIPPED <n>
MEMSLICE_UNREADABLE <blocks>
MEMSLICE_DONE <json 绝对路径> <块数> <读到的字节数>
```

`MEMSLICE_FALLBACK` 是 `MemoryMapDB.getMemFallbackWarnings()` 在本档导出期间的增量：内核
拒绝某块的镜像时累加，所以它是「这档有没有从 native 路径退回」的直接答案。
`MEMSLICE_FILEBYTES_SKIPPED` 是同一导出期间 `MemoryBlockDB.getFileBytesSkipped()` 的增量：
读触及已被写过的 file-bytes 层时留 Java 的计数——它是「期望间隙」的可审计计数，与
fallback 分开记、与 100% 覆盖率硬门交叉（见 §8）。

## 8. 判据与证据

- PASS = 两份归一 JSON 文本相等（0 差异）**且**开档 `served>0` **且**开档
  `MEMSLICE_FALLBACK 0` **且**开档 `nativeBytes == bytesRead`（受测读路径覆盖率 100%，
  口径见 `l2-slice-memory-design.md` §9.1：`bytesRead` 含 head/tail 采样）**且**开档
  `MEMSLICE_FILEBYTES_SKIPPED 0`；否则 FAIL，脚本非零退出。关档不要求 fallback 为 0——它从没走过
  native 路径，也就无从退回。未完全命中回退 Java 不产生 warning，所以 `fallback==0`
  不能单独证明全覆盖；`nativeBytes==bytesRead` 是硬门，`fileBytesSkipped` 是命名间隙的交叉计数。
- 若出现差异，是真缺陷：先解码复现，按 D9 三层（整块 digest / 边界采样 / 分页采样）
  定位到具体层，再单独 commit 修并附证据链。
- 入库只放 ≤200 KB 的摘要：两档导出 `mem-slice-{off,on}.json`、归一产物
  `normalized-{off,on}.json`、`normalized-diff.txt`、`block-sha256.txt`、两次完整转录
  `off-run.txt`/`on-run.txt`（含 `MEMSLICE_DONE` 与 `MEMSLICE_FALLBACK` 各一行）、
  `run-summary.json`（判据汇总与两条 `MEMSLICE_DONE`）、`source-hashes.json`、
  `gate-command.txt`（实际跑的两条 `analyzeHeadless` 命令及语料/HEAD 出处）。转录写成
  `.txt` 是因为仓里 `.gitignore` 忽略 `*.log`，证据必须可提交。

## 9. 已知边界

- 语料是 Notepad++ 的 PE 导入结果，只覆盖该导入实际产生的子块组合；其余形态（合成
  FileBytes/Buffer/Uninitialized 三段、BitMapped/ByteMapped）由
  `MemSliceOracleTest` 的夹具覆盖，不靠语料。
- **本语料的 native 覆盖很薄，不足以单独证明内核字节正确性**：8,566,392 B 里只有 280 B
  由内核服务（开档 `served=21`），而且这 280 B 全为 `0x00`——每块尾段是
  `subType=2` 的 Buffer 子块（PE 折叠/VirtualSize 对齐的补零），其首末 4 字节的 sha256
  都是四字节零的 `df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119`。
  所以本闸门真正的产出是「同一个程序在两档下逐块字节一致」，对内核「读到的字节对不对」
  近乎空转；那条强证据在差分测试（T6）。本闸门只作回归哨兵，不当作达标证书。
- 采样落进 Buffer 子块的那部分字节全为 `0x00`（见上），语料里也没有 BitMapped/ByteMapped
  块，所以本闸门只证明「两档逐块一致」，不证明「内核读到的非零字节正确」。非零字节的
  native 正确性归 T6 差分测试；单测里的合成夹具只有在内核 DLL 可用时才真的走内核，
  因此 `MemSliceOracleTest` 的路由断言需要
  `-I docs/programdb/tools/native-managed.init.gradle`，没有 DLL 时按仓内惯例跳过
  （与 `db.NativeMemoryViewTest` 一致），而不是假绿。
- `Memory` 层便利读写（`getInt/findBytes/setXxx`）不在口径内，M1 不搬它们。
- 导出是只读的：工具不写内存、不改库，只在被观察程序的只读路径上读字节。

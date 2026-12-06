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
MEMSLICE_UNREADABLE <blocks>
MEMSLICE_DONE <json 绝对路径> <块数> <读到的字节数>
```

## 8. 判据与证据

- PASS = 两份归一 JSON 文本相等（0 差异）**且**开档 `served>0`；否则 FAIL，脚本非零退出。
- 若出现差异，是真缺陷：先解码复现，按 D9 三层（整块 digest / 边界采样 / 分页采样）
  定位到具体层，再单独 commit 修并附证据链。
- 入库只放 ≤200 KB 的摘要：归一产物、`normalized-diff.txt`、`block-sha256.txt`、
  完整两次日志（含两条 `MEMSLICE_DONE`）、`run-summary.json`、`source-hashes.json`。

## 9. 已知边界

- 语料是 Notepad++ 的 PE 导入结果，只覆盖该导入实际产生的子块组合；其余形态（合成
  FileBytes/Buffer/Uninitialized 三段、BitMapped/ByteMapped）由
  `MemSliceOracleTest` 的夹具覆盖，不靠语料。
- `Memory` 层便利读写（`getInt/findBytes/setXxx`）不在口径内，M1 不搬它们。
- 导出是只读的：工具不写内存、不改库，只在被观察程序的只读路径上读字节。

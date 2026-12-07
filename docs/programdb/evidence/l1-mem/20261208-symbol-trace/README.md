# 符号域两引擎等价性骨架（LS-3 M1 第 6 项的起点）

2026-12-08。目的：`M1` 说「必须同时补符号域的差分骨架」——先用最小代价证明
**同一份确定性符号工作负载在两个存储引擎上留下逐字节相同的行**，再谈下沉代码。

## 素材

| 文件 | 内容 |
|---|---|
| `run-off.txt` / `run-on.txt` | 两次 headless 运行日志（含 `DIGEST` 行） |

语料 `C:\Program Files\Notepad++\notepad++.exe`（8,546,288 B），`-noanalysis`（只导入不分析，快且确定），
head `12132f7147`。引擎开关用 `JAVA_TOOL_OPTIONS` 传给 JVM（`-Dghidra.db.native*.enabled`）。

## 驱动

`Ghidra/Framework/DB/ghidra_scripts/SymbolTraceDriver.java`：在导入后的程序上跑固定序列——

1. 事务内：在 `imageBase+0x100` 建 `SYMTRACE_A` → 改名 `SYMTRACE_A1` → 改名 `SYMTRACE_A2`；
   在 `+0x200` 建 `SYMTRACE_B` 并删除；在 `+0x300` 建 `SYMTRACE_C`；提交。
2. 新事务建 `SYMTRACE_ROLLED_BACK`（`+0x400`）后回滚。

跑完对 `Symbols` 与 `Label History` 全表按 key 升序做 FNV-1a 64 摘要（行的每一列取
`DBRecord.getBinaryData(i)` 的十六进制，null 记 `null`）。

**口径**：`Label History` 只取前 3 列（`Address`/`Action`/`Labels`）入摘要——它的 `User` 与 `Date`
两列是当前用户与墙钟时间，两次运行必然不同（第一次跑全 5 列时两引擎 `fnv` 不同，就是这个原因，
不是引擎差异）。

## 命令

```powershell
New-Item -ItemType Directory -Force build\l1-symtrace\off, build\l1-symtrace\on
# OFF（默认开关全关）
analyzeHeadless build\l1-symtrace\off off -import "C:\Program Files\Notepad++\notepad++.exe" -noanalysis `
  -scriptPath Ghidra\Framework\DB\ghidra_scripts -postScript SymbolTraceDriver.java -deleteProject
# ON
$env:JAVA_TOOL_OPTIONS='-Dghidra.db.nativeBufferMgr.enabled=true -Dghidra.db.nativeManaged.enabled=true -Dghidra.db.nativeTable.enabled=true -Dghidra.db.nativeMem.enabled=true'
analyzeHeadless build\l1-symtrace\on on -import "C:\Program Files\Notepad++\notepad++.exe" -noanalysis `
  -scriptPath Ghidra\Framework\DB\ghidra_scripts -postScript SymbolTraceDriver.java -deleteProject
Remove-Item Env:\JAVA_TOOL_OPTIONS
```

## 结果

| 表 | 行数 | OFF `fnv` | ON `fnv` |
|---|---|---|---|
| `Symbols` | 11,487 | `655ed9c8e4bb3fe9` | `655ed9c8e4bb3fe9` |
| `Label History`（3 列） | 11,502 | `361edc942f37ea37` | `361edc942f37ea37` |

ON 腿日志确认四个后端都是原生（`L0 native buffer manager ACTIVE`、`L1 native table ACTIVE`、
`L1 native chained buffer ACTIVE`、`L1 native memory view ACTIVE`，`abi=0x10001`）。

## 判读

1. **符号域的行在两引擎上逐字节相同**，包括我们新建/改名/删除/回滚的那几行
   （键号分配、`Primary`/`Flags`/稀疏列编码都一致）——`M1` 的行判据可以先立起来。
2. `Label History` 的行数相同但**列里有墙钟/用户**，所以符号域的差分判据必须显式排除这两列，
   否则会得到稳定的假红（与 `LS-1` 里「0 行对 0 行」是同一类坑，方向相反）。
3. 这个骨架还不是 `M3` 的判据：它没有覆盖「两引擎各自存盘后互相读回」，也没有跑
   `getPrimarySymbol`/`getSymbols(namespace)` 这些热查询（§9.7）。`M3` 要把这两条补上。

## 踩到的坑

- `DBRecord` 没有 `getFieldCount()`，列数是 `getColumnCount()`（`db/DBRecord.java:157`）。
- `Program` 没有 `getDBHandle()`，要反射 `getClass().getMethod("getDBHandle")`。
- `Start-Process` 不加 `-Wait` 时包装进程先退出，后台 java 会被连带杀掉（日志只写到一半）；
  必须 `-Wait` 或放到后台 job 里等。
- 被中断的 headless 会留下 `*.lock` / `*.lock~`，下次跑报 `LockException`；删掉临时工程即可。
# SymbolManager 消费者计数（LS-3 M1 第 1 项）

2026-12-08。目的：`LS-3` 的 `M1` 要「先量消费者」，即在决定符号域第一段原生服务面之前，
先知道**真实工作负载到底调 SymbolManager 的哪些方法、各调多少次**。

## 素材

| 用途 | 文件 |
|---|---|
| 打开既有工程（只 open，不分析）时的计数 | `open.txt` |
| 全新导入 + 全分析（notepad++.exe）后的计数 | `analysis.txt` |

语料：`C:\Program Files\Notepad++\notepad++.exe`（8,546,288 B，sha256 `C52C9ED2…B3CF`）。
提交：`c79493e56d`（master）。

## 做法

临时在 `SymbolManager` 里加静态计数器（**已回退，未入库**）：

```java
	private static final java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicLong> PROBE =
		new java.util.concurrent.ConcurrentHashMap<>();

	private static void probe(String name) {
		PROBE.computeIfAbsent(name, k -> new java.util.concurrent.atomic.AtomicLong()).incrementAndGet();
	}

	public static String probeReport() {
		StringBuilder sb = new StringBuilder();
		PROBE.entrySet().stream()
				.sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
				.forEach(e -> sb.append("PROBE ").append(e.getKey()).append(' ')
						.append(e.getValue().get()).append('\n'));
		return sb.toString();
	}
```

`probe("<label>")` 插在 13 个入口的第一行：
`getNumSymbols`、`removeSymbolSpecial`、`getSymbol(id)`、`getSymbolsAsIterator(addr)`、
`getSymbols(addr)`、`getUserSymbols(addr)`、`getPrimarySymbol(addr)`、`getSymbols(namespace)`、
`getSymbols(name)`、`getSymbolIterator()`、`getDefinedSymbols()`、`createLabel(ns)`、
`createMemoryFunctionSymbol`。
脚本 `SymbolProbe.java`（临时，已删）在运行末尾打印 `probeReport()`。

## 命令

```powershell
# 只打开
analyzeHeadless build\l1-table-report\proj-6cf99d0a l1tables -process notepad++.exe -noanalysis `
  -scriptPath Ghidra\Framework\DB\ghidra_scripts -postScript SymbolProbe.java

# 全新导入 + 全分析
New-Item -ItemType Directory -Force build\l1-symbol-probe
analyzeHeadless build\l1-symbol-probe symprobe -import "C:\Program Files\Notepad++\notepad++.exe" `
  -scriptPath Ghidra\Framework\DB\ghidra_scripts -postScript SymbolProbe.java -deleteProject
```

## 结果

只打开：**1 次**调用（`getSymbols(name)` ×1）——打开程序几乎不经过符号查询。

全分析（一次导入）：

| 方法 | 次数 |
|---|---|
| `getSymbol(long)` | 428,276 |
| `getPrimarySymbol(Address)` | 394,027 |
| `getSymbols(Namespace)` | 197,585 |
| `createMemoryFunctionSymbol` | 87,049 |
| `getSymbols(Address)` | 46,357 |
| `createLabel(Address, String, Namespace, SourceType)` | 28,809 |
| `getSymbols(String)` | 14,980 |
| `getSymbolsAsIterator(Address)` | 4,394 |
| `getSymbolIterator()` / `getNumSymbols` / `removeSymbolSpecial` / `getUserSymbols` / `getDefinedSymbols` | 0 |
| **合计** | **1,201,477** |

## 判读

1. **热路径是「按 id 取」和「按地址取主符号」**，两者合计 82.2 万次（68%），
   再加「按命名空间列举」19.8 万次（16%）⇒ 三者占 84%。
2. 这三条恰好都落在 §9.2 说的**Java 私有二级索引**上：`getPrimarySymbol(Address)` 走
   `symbolsByAddr`，`getSymbols(Namespace)` 走 `symbolsByNamespace`，`getSymbol(long)` 走主表键查找
   （主表可下沉，索引表不行）。所以「把 `Symbols` 的行搬进内核」只覆盖 428,276 次里的**取行部分**，
   索引查询仍留 Java ⇒ `LS-3` 退出判据不得宣称「符号域已脱离 JVM」。
3. 写路径可观：`createMemoryFunctionSymbol` 8.7 万 + `createLabel` 2.9 万 ≈ 11.6 万次分配/写入，
   且都要 `getKey()` 分配记录号（`UC-C2` 的 D1）。
4. 打开路径几乎为零 ⇒ 「打开更快」不是符号域能兑现的收益，收益面只在**分析**。
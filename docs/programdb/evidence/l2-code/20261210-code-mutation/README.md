# LS-2 code-M2 写后行等价（Task 5）

2026-12-10。目的：证明 `Instructions` / `Data` / `Comments` 三表的**写入**经内核后，
程序的行为与 Java 路径一致。这是 `M2` 唯一还可判的形态（`Task 4` 的两种形态均不成立，
见计划文件 §6 的裁定）。

## 素材

| 文件 | 内容 |
|---|---|
| `run-off.txt` / `run-on.txt` | 第一对 headless 日志（含 `DIGEST` / `COUNTERS`） |
| `run-off-2.txt` / `run-on-2.txt` | 第二对，用于验证摘要可复现 |

语料 `C:\Program Files\Notepad++\notepad++.exe`（8,546,288 B），`-noanalysis`，
`master` 合并 `l2/code` 后的本树。

## 驱动

`Ghidra/Framework/DB/ghidra_scripts/CodeMutationDriver.java`：在导入后的程序上跑固定序列——

1. 事务内 `clearCodeUnits` 清出工作区（`codeBase = 首个可执行块起点 + 0x100`，数据区 `+0x200`）。
2. **指令**：在 `i1` 建指令，按其真实长度推进到 `i2`、`i3` 各建一条；再在 `i3+0x40` 建第四条后删除。
   （x86 变长，固定步长会落进前一条内部形成 offcut——这是首次运行 `instrB=FAIL` 的原因。）
3. **数据**：`Byte`/`Word`/`DWord` 各建一个，然后删掉第三个。
4. **注释**：五种 `CommentType` 全写一遍，再改 `EOL`、清 `POST`。
5. 事务内断言 8 条（写入必须立即可见），提交后再断言 10 条（提交后必须仍在）。

之后另起一个事务写一条注释再回滚——**只报告不断言**，因为 headless 不认脚本侧回滚
（`design/l2-slice-symbol-design.md` §9.9）；两腿只需对这条行为一致。

**不落盘**：headless 不保存脚本对程序的改动（脚本内 `save` 抛 `ReadOnlyException`），
所以摘要是在内存里、变更之后立刻算的。

## 摘要口径

| 表 | 口径 | 为什么 |
|---|---|---|
| `Instructions` | 语义视图：`(地址, 助记符, 长度, 字节)` | 原始行带 `Prototypes` 记录键，引擎选择会改变键→名映射（DA86：shell32 上 73/131 键不同，但 1,218 个类型名全同）。比键会得到稳定的假红。 |
| `Data` | 语义视图：`(地址, **类型名**, 长度, 字节)` | 同上，`Data Type ID` 是引用键。 |
| `Comments` | 原始行全 5 列 | 列全是纯字符串，无键引用，字节相等才有意义。 |

另报行数，防止「行悄悄丢了但哈希仍相等」。

## 结果

| 表 | 行数 | OFF `fnv` | ON `fnv` | 判定 |
|---|---|---|---|---|
| `Instructions` | 28 | `56dc2b6ec7e1972f` | `56dc2b6ec7e1972f` | SAME |
| `Data` | 45,907 | `e2a810efe8a9d91f` | `e2a810efe8a9d91f` | SAME |
| `Comments` | 4,401 | `037eac2ba3e858d6` | `037eac2ba3e858d6` | SAME |

两对运行（`run-off-2.txt` / `run-on-2.txt`）复现同样三个摘要；四份留档日志、
共 12 个摘要观测全部相同。

## 假绿排查（这次差点又中）

第一版两腿摘要也相同，但那是**假的**：两腿其实都走了 Java 路径。根因是 build-id 校验失败——

- `Ghidra/Features/Base/build/resources/main/ghidra_native_build.properties` 是 12-09 留下的
  旧副本（`29c35db2…`），而 DLL 已重建为 `a42018ce…`。
- 这个文件不是源码，是 `docs/programdb/tools/native-code.init.gradle:71` 这类 init 脚本
  写进 `build/resources/main` 的残留；`Base.jar` 把它打进包里，headless 类路径先命中它，
  于是每一层 native 都被 `build-id mismatch` 关掉。

修法：删掉 Base 的残留 + 重建 `:Base:jar`；再重建 `:DB:jar`（它的资源是 12-10 01:5x 生成的，
但 jar 还是 12-09 21:17 的，缺这一项）。

修后 ON 腿六条 `ACTIVE` 全在（`L0 native buffer manager`、`L0 native BufferMgr`、
`L1 native table`、`native code view`、`L1 native chained buffer`、`L1 native memory view`，
`abi=0x10001`）。

**决定性的判据是 `COUNTERS` 行**：

| 腿 | javaPoints | javaIterations | nativePoints | nativeBatches | nativeRows |
|---|---|---|---|---|---|
| OFF | 116,957 | 4 | **0** | 0 | 0 |
| ON | **0** | **0** | 136,203 | 191 | 45,964 |

两腿走的是完全不同的代码路径，摘要却逐位相同——这才让「SAME」有意义。
`javaPoints` 在 116,957 / 116,962 之间抖动，那是计数器自身的粒度，不影响摘要。

## 判读

1. 代码三表的**写入**经内核后，程序的语义视图与 Java 路径逐位一致，包括我们新建、
   修改、删除、以及回滚留下的那几行。
2. `Instructions` / `Data` / `Comments` 的 `put` / `delete` **已经在**内核里
   （`Table.putRecord` → `putNativeRecord` → `gn_table_put`，见片设计 §3.4），本证据证明的是
   这条既有路径不改变可观察行为——所以 `M2` 不需要新增第二写路径，就此关账。
3. 本证据**不覆盖**：整库字节相等（DA27 已永久废弃）、全分析场景（顺序敏感，
   ON 在 8 次里有 2 次偏离）、以及跨引擎互读（那属于 `M3`）。
4. 遗留问题：`build/resources/main` 下的 build-id 残留会跨构建存活，任何走 headless
   的手工验证都可能再次静默降级。判据里必须带 `COUNTERS` 这类路径证据，不能只看摘要相等。

# Ghidra C++ 服务端反编译器管道协议规格

> 状态：stage0 草稿（基于工作副本静态阅读，未经运行验证）。
> 源码根：`Ghidra/Features/Decompiler/src/decompile/cpp/`。
>
> **重要澄清**：`marshal.hh` 中的 `PackedDecode` / `PackedEncode` 是**协议层的字段打包编解码器**
> （把 `ElementId`/`AttributeId` 描述的记录序列化成字节流），**不是机器码指令解码器**。
> 它与 `Architecture` / `Translate` / `Sleigh` 的指令解码完全无关。协议本身不承载指令位流；
> 指令只以反汇编文本或 p-code 文本形式出现（见 §2 `disassemble`、`dump`）。

> **⚠️ 修正说明（见 [crosscheck.md](crosscheck.md)）**：本文档 §2/§3 的分析对象是**通用交互式 shell**
> `ifacedecomp.cc`（给人手输命令用，含 `disassemble`/`dump`/`print C` 等约 120 个命令），**不是**
> 对接 Java 的 Ghidra 后端。真实后端是：
> - 命令表（仅 7 个）：`ghidra_process.cc:492-499`（`registerProgram`/`deregisterProgram`/`flushNative`/`decompileAt`/`structureGraph`/`setAction`/`setOptions`）
> - 命令分发：`ghidra_process.cc:457-479` `GhidraCapability::readCommand`（对齐 type=2、读文本 verb、查 commandmap）
> - 回调查询的服务端：`ghidra_arch.cc:538 getPcode`、`:723 getBytes`、`:833 getPcodeInject`（对应 Java `DecompileCallback`）
>
> §1（PackedFormat 编码规则）与生命周期仍然正确且适用；§2/§3 的命令码表/回调结论**不可直接用于阶段 1**，
> 请以 `crosscheck.md` §2 的文件清单与 §3 的已确认锚点为准。建议后续把 §2/§3 重写为基于 `ghidra_process.*` 的版本。

## 目录

1. [PackedDecode / PackedEncode 编码规则](#1-packeddecode--packedencode-编码规则)
2. [命令码表（请求 → 服务端）](#2-命令码表请求--服务端)
3. [回调查询码表（服务端 → 请求方）](#3-回调查询码表服务端--请求方)
4. [生命周期](#4-生命周期)
5. [待核实清单](#5-待核实清单)

---

## 1. PackedDecode / PackedEncode 编码规则

### 1.1 总体形态

协议是**无长度前缀的、逐记录自描述的带符号字节流**（`marshal.hh:479`）：
"All bytes in the encoding are expected to be non-zero." 记录不是定长结构，
每条记录以 header 字节的 2 个高位区分类型，因此解码器靠状态机前推。

- 无网络字节序概念：无 16/32 位定长整数字段，故不存在 endian 问题。
  变长整数按 **7 bits/byte、高位在前（MSB-first）** 组织，最高位 `0x80` 固定置 1 作续读标记。
- 无显式长度前缀（length prefix）。记录边界由 header 类型 + 属性类型码 + 长度码推导；
  仅字符串携带长度整数，长度即字符串**字节数**（UTF-8，非字符数）(`marshal.hh:501-502`)。

### 1.2 Header 字节（`marshal.hh:504-509`）

| 名称 | 值 | 含义 |
|---|---|---|
| `HEADER_MASK` | `0xc0` | header 中编码记录类型的位 |
| `ELEMENT_START` | `0x40` | 元素开始（`01xiiiii`） |
| `ELEMENT_END` | `0x80` | 元素结束（`10xiiiii`） |
| `ATTRIBUTE` | `0xc0` | 属性开始（`11xiiiii`） |
| `HEADEREXTEND_MASK` | `0x20` | id 还有后续字节 |
| `ELEMENTID_MASK` | `0x1f` | header 内低 5 位 id |

`writeHeader()` 逻辑（`marshal.hh:687-701`）：

```
if (id > 0x1f) {
  header |= 0x20;                       // 声明 id 扩展
  header |= (id >> 7);                  // 高位 id 并入 header 低 5 位
  uint1 extendByte = (id & 0x7f) | 0x80;
  put(header); put(extendByte);         // 2 字节
} else {
  header |= id; put(header);            // 1 字节
}
```

### 1.3 属性类型字节与长度码（`marshal.hh:487-499, 513-526`）

属性头之后紧跟一个 type 字节 `ttttllll`：高 4 位类型码，低 4 位长度码
（`TYPECODE_SHIFT = 4`，`LENGTHCODE_MASK = 0xf`）。

| 类型码 | 名称 | 值 | 长度码语义 |
|---|---|---|---|
| `TYPECODE_BOOLEAN` | boolean | 1 | 0 = false，1 = true；无后续整数 |
| `TYPECODE_SIGNEDINT_POSITIVE` | 正整数 | 2 | 整数字节数 |
| `TYPECODE_SIGNEDINT_NEGATIVE` | 负整数（存取反形式） | 3 | 整数字节数 |
| `TYPECODE_UNSIGNEDINT` | 无符号整数 | 4 | 整数字节数 |
| `TYPECODE_ADDRESSSPACE` | 基本地址空间 | 5 | 整数 = 空间索引 |
| `TYPECODE_SPECIALSPACE` | 特殊地址空间 | 6 | 无整数，码值见下 |
| `TYPECODE_STRING` | 字符串 | 7 | 整数 = 字符串长度 |

特殊空间码（`marshal.hh:522-526`）：`SPECIALSPACE_STACK=0`、`JOIN=1`、`FSPEC=2`、
`IOP=3`、`SPACEBASE=4`。

### 1.4 变长整数（`marshal.hh:498-499, 510-512`）

每字节 `1iiiiiii`：`0x80` 恒置 1，`RAWDATA_MASK=0x7f` 取 7 位数据，
`RAWDATA_BITSPERBYTE=7`。**长度码 0 表示整数值 0 且无后续字节。**

### 1.5 解码器输入模型（`marshal.hh:529-556, 625-683`）

- `PackedDecode : public Decoder`，输入以 `list<ByteChunk>` 分块缓存
  （`ByteChunk{start,end}`，`BUFFER_SIZE` 每块）。
- `Position` = 迭代器 + `current`/`end` 裸指针，跨块边界自动续读。
- `getNextByte(pos)` (`:642`) / `getBytePlus1(pos)` (`:625`)：越过 `inStream.end()` 抛
  `DecoderError("Unexpected end of stream")`。
- `advancePosition(pos,skip)` (`:660`)：跨块前进，越界抛 `DecoderError("Unexpected end of stream")`。
- `allocateNextInputBuffer(pad)` (`:677`)：分配 `BUFFER_SIZE+pad` 并挂入流。
- 编码端 `PackedEncode : public Encoder`，构造于 `ostream&`（`marshal.hh:609`）。

### 1.6 符号名 ↔ 数值 id 的双向映射

`ElementId` / `AttributeId` 通过 `find(name, scope)` 查表，scope 非 0 一律返回
`*_UNKNOWN`（`marshal.hh:712-737`）。`scope == 0` 时走 `unordered_map` 反查。
解析失败得到 `ELEM_UNKNOWN` / `ATTRIB_UNKNOWN` 占位符（`marshal.hh:703-705`）。

### 1.7 已知的属性 / 元素符号名（`marshal.hh:739-776`）

属性（26 个）：`align bigendian constructor destructor extrapop format hiddenretparm id index
indirectstorage metatype model name namelock offset readonly ref size space thisptr type typelock
val value wordsize storage stackspill`

元素（10 个）：`data input off output returnaddress symbol target val value void`

---

## 2. 命令码表（请求 → 服务端）

**没有数值命令码。** 命令是**文本动词序列**，通过
`IfaceStatus::registerCom(IfaceCommand*, "verb", "noun", ...)` 注册到命令树
（`ifacedecomp.cc:34`），由 `status->runCommand()` 分派（`ifacedecomp.cc:3697`）。
每个命令实现 `execute(istream &s)`，参数从**同一行剩余文本**读取（空格分词）。
首个匹配 token 即命令，故 `//`、`#`、`%` 也可作为注释命令（`ifacedecomp.cc:37-39`）。

### 2.1 会话与脚本

| 命令 | 注册行 | 说明 |
|---|---|---|
| `quit` | `ifacedecomp.cc:40` | 退出服务循环 |
| `history` | `:41` | 历史 |
| `openfile write` | `:42` | 打开输出文件（写） |
| `openfile append` | `:43` | 追加 |
| `closefile` | `:44` | 关闭 |
| `echo` | `:45` | 回显 |
| `source <filename>` | `:47` | 打开脚本作为新命令源（`:3751`） |
| `option` | `:48` | 设 `ArchOption`（`:307`） |
| `continue` | `:150` | 继续 |
| `//` `#` `%` | `:37-39` | 注释（**须紧跟空格**） |

### 2.2 程序装载 / 架构

| 命令 | 注册行 |
|---|---|
| `parse file` | `:49` |
| `parse line` | `:50` |
| `adjust vma` | `:51` |
| `load function` | `:52` |
| `load addr` | `:53` |
| `read symbols` | `:54` |
| `clear architecture` | `:55` |
| `print language` | `:84` |
| `parse rule` | `:147` |
| `experimental rules` | `:148` |

### 2.3 映射（地址 / 符号 / 原型）

| 命令 | 注册行 | 命令 | 注册行 |
|---|---|---|---|
| `map address` | `:56` | `map function` | `:60` |
| `map hash` | `:57` | `map externalref` | `:61` |
| `map param` | `:58` | `map label` | `:62` |
| `map return` | `:59` | `map convert` | `:63` |
| | | `map unionfacet` | `:64` |

### 2.4 反编译与输出（管道主干）

| 命令 | 注册行 | 说明 |
|---|---|---|
| `disassemble` | `:65` | 反汇编 |
| `decompile` | `:66` | 触发反编译（`:891`） |
| `dump` | `:67` | p-code dump（`:845`） |
| `binary` | `:68` | 二进制 dump（`:862`） |
| `print C` | `:85` | C 结构体输出（`:981`） |
| `print C flat` | `:86` | 平铺 C（`:925`） |
| `print C globals` | `:87` | 全局量（`:939`） |
| `print C types` | `:88` | 类型（`:951`） |
| `print C xml` | `:89` | XML 形式（`:965`） |
| `print parammeasures` | `:90` | |
| `produce C` | `:91` | 产出 C 源码（`:2388`） |
| `produce prototypes` | `:92` | 产出原型（`:2440`） |
| `print raw` | `:93` | |
| `print inputs` / `print inputs all` | `:94`/`:95` | |
| `print high` | `:104` | 高级 p-code（`:1298`） |
| `print varnode` | `:109` | |
| `print map` | `:108` | |
| `print tree varnode` / `print tree block` | `:105`/`:106` | |
| `print localrange` | `:107` | |
| `print spaces` | `:103` | |
| `count pcode` | `:116` | |

### 2.5 交互式 / 调试 / 测试

`list action`(`:96`) `list override`(`:97`) `list prototypes`(`:98`) `list test commands`(`:144`)
`load test file`(`:143`) `execute test command`(`:145`) `break start`(`:101`) `break action`(`:102`)
`debug action`(`:152`) `trace break/address/enable/disable/clear/list/propagation`(`:153-163`)
`break jumptable`(`:159`) `analyze range`(`:142`) `structure blocks`(`:141`)

### 2.6 强制 / 覆盖 / 全局

`force goto`(`:69`) `force varnode`(`:70`) `force datatype`(`:71`)
`override prototype`(`:72`) `override jumptable`(`:73`) `override flow`(`:74`) `override destination`(`:75`)
`deadcode delay`(`:76`) `global add`(`:77`) `global remove`(`:78`) `global spaces`(`:79`)
`global registers`(`:80`) `set context`(`:99`) `set track`(`:100`)

### 2.7 函数/变量修改与图

`rename`(`:119`) `retype`(`:120`) `remove`(`:121`) `isolate`(`:122`)
`prototype lock`(`:123`) `prototype unlock`(`:124`) `comment instruction`(`:125`)
`type varnode`(`:117`) `name varnode`(`:118`) `pointer setting`(`:139`) `prefersplit`(`:140`)
`volatile`(`:137`) `readonly`(`:138`)
`callgraph build`(`:129`) `callgraph build quick`(`:130`) `callgraph dump`(`:131`)
`callgraph load`(`:132`) `callgraph list`(`:133`)
`fixup call`(`:134`) `fixup callother`(`:135`) `fixup apply`(`:136`)
`find varnode hash`(`:126`) `find op hash`(`:127`) `duplicate hash`(`:128`)
`graph dataflow`(`:81`) `graph controlflow`(`:82`) `graph dom`(`:83`)
`reset actionstats`(`:115`) `print actionstats`(`:114`)
`print cover high`(`:110`) `print cover varnode`(`:111`) `print cover varnodehigh`(`:112`)
`print extrapop`(`:113`) `print varnode`(`:109`)

> 完整可执行命令签名（参数个数/类型）见各 `Ifc*::execute(istream&)` 实现，
> 行号见 `ifacedecomp.cc:295`–`:3751` 的连续定义表。

---

## 3. 回调查询码表（服务端 → 请求方）

**同样没有数值回调码。** 服务端是纯**请求/响应**模型：它不回拨请求方，
而是把结果写到 `ostream`（`main` 里是 `cout`），请求方按文本/XML 解析。

### 3.1 响应通道

- `GhidraCapability::readCommand(cin, cout)` 每次读一条命令并写回结果
  （`ghidra_process.cc:527`）。返回 0 表示应继续循环。
- `runCommand()` 逐个执行已注册命令（`ifacedecomp.cc:3697`）。
- 所有 `execute()` 签名统一为 `execute(istream &s)`，第 2 个参数即输出流（见
  `ifacedecomp.cc` 各类定义）。**响应格式由命令决定，无统一信封。**

### 3.2 可作"查询"语义使用的命令（返回数据而非修改状态）

| 类别 | 命令 |
|---|---|
| 代码生成 | `decompile`, `produce C`, `produce prototypes` |
| 打印 | `print C`, `print C flat`, `print C globals`, `print C types`, `print C xml`, `print raw`, `print high`, `print inputs[ all]`, `print language`, `print spaces`, `print localrange`, `print map` |
| 结构/变量 | `print varnode`, `print tree varnode`, `print tree block`, `print extrapop`, `print actionstats`, `print parammeasures` |
| 反汇编 | `disassemble`, `dump`, `binary` |
| 计数/统计 | `count pcode`, `print actionstats` |
| 图 | `graph dataflow`, `graph controlflow`, `graph dom`, `callgraph list`, `callgraph dump` |
| 列表 | `list action`, `list override`, `list prototypes`, `list test commands` |
| 测试 | `execute test command <n>-<m>`（`:3474`，范围须含连字符，否则抛 `IfaceExecutionError("Missing hyphenated command range")`，`:3491`） |

### 3.3 中断 / 断点式回调（唯一"异步"语义）

`break start`（`:1210`）、`break action`（`:1184`）、`break jumptable`（`:3657`）
用于反编译过程中设置断点；配合 `continue`（`:2503`）恢复。这是最接近"回调"的机制，
但触发点仍在同一命令流内。

---

## 4. 生命周期

### 4.1 启动

`ghidra_process.cc:511` `int main(int argc, char **argv)`：

1. `signal(SIGSEGV, &segvHandler)` 安装崩溃处理；`_WINDOWS` 下对 stdin/stdout 调
   `_setmode(_fileno(...), _O_BINARY)`（`ghidra_process.cc:516-521`）——
   **Windows 上必须二进制模式，否则 `0x0a`/`0x0d` 会被破坏**，这是跨平台实现的关键约束。
2. `AttributeId::initialize()`、`ElementId::initialize()`、`CapabilityPoint::initializeAll()`
   （`:522-524`）——注册 id 表与能力点，**必须先于任何解码**。
3. 循环 `while (status == 0) status = GhidraCapability::readCommand(cin, cout);`(`:526-528`)。
4. 退出时 `GhidraCapability::shutDown()`(`:529`)。

旧版/独立入口 `consolemain.cc:176`：`main(argc, argv)` 解析 `-i <initscript>`、`-s <extrapath>`
（`:186-192`），并用 `FileManage::discoverGhidraRoot(argv[0])` 定位安装根（`:194`）。
`sleighexample.cc:293` 另有 `disassemble|pcode|emulate` 子命令入口（`:299-301`）。

### 4.2 会话流程

```
启动 → initialize id 表 → [ readCommand → runCommand → execute(istream&) ]* → shutDown
```

- 命令是**有状态**的：`IfaceDecompData` 持有 architecture、callgraph、断点等跨命令状态。
- `clear architecture`（`:521`）、`clearArchitecture()`（`:277`）重置架构态。
- `abortFunction(ostream&)`（`:268`）放弃当前函数。
- 崩溃时 `segvHandler` 调 `_Exit(1)`（`:506`），**不做任何清理**，以免 Windows 弹崩溃对话框。

### 4.3 数据（marshal）生命周期

`PackedEncode` 写 `ostream` → 分块字节流 → `PackedDecode::allocateNextInputBuffer` 挂入
`inStream` → `Position` 游标推进 → 元素 open/close 由 `ELEMENT_START`/`ELEMENT_END` 配对。
解码器无"整包长度"，靠 EOF 异常终止（`marshal.hh:633,651,667`）。

---

## 5. 待核实清单

1. **命令参数文法**：本文件只列了动词序列，未逐一核对每个 `execute()` 的参数个数、
   默认值与报错文案（`ifacedecomp.cc:295`–`:3751` 共约 120 个实现）。
2. **响应格式**：`print C` / `decompile` 的确切输出模板（XML 属性名、C 注释包裹方式）
   未取证；需读 `print.hh` / `xmlprint.cc` 或实跑取样。
3. **`GhidraCapability::readCommand` 的分帧规则**：是否按 `\n` 分行、如何处理 EOF、
   是否支持多行续行，均未读 `capability.cc`。
4. **id 数值分配**：`AttributeId::initialize()` / `ElementId::initialize()` 的实际赋值顺序
   （在 `marshal.cc`）未核对，故 §1.7 只有符号名没有字面值。
5. **`ATTRIB_CONTENT`（`marshal.hh:705`）的 id 值**及 `ELEM_UNKNOWN`/`ATTRIB_UNKNOWN` 的
   哨兵 id 具体数值未取证。
6. **`BUFFER_SIZE` 的具体值**（`marshal.hh:537` 仅声明）未取证，应在 `marshal.cc`。
7. **UTF-8 校验**：字符串长度是字节数（`marshal.hh:501`），但未确认是否有合法性检查。
8. **旧 `ifaceterm.cc`**：本轮未在该文件找到 `main`/参数（grep 无匹配），
   需确认其是否仍为活跃入口或已被 `ghidra_process.cc` 取代。
9. **负数整数（type 3）的"取反形式"**具体位模式（补码 vs 反码）未验证（`marshal.hh:491`）。
10. **Java 侧对端**：`DecompileDriver` / `DecompileResults` 如何拼接命令、如何解析响应，
    未取证，是端到端协议闭合的缺口。
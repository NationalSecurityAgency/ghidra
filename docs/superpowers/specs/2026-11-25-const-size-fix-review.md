# const-size 修复设计 — builder check

## 1. 判别器结论
**部分钉死（核心机制已确认，C++ 侧 raw_size 尚需探针）**：Java 侧 const varnode 的 size 来自模板声明（`PcodeEmit.java:438` `vn.size = (int) vntpl.getSize().fix(walker)`），**不是**写死 4；写死 4 只出现在动态 spacebase 路径（`:528`/`:562`，需 `vn.isDynamic(walker)` 为真，`:516`）。golden=8 说明 POP/stmdb 的 const 是**非动态模板、声明宽度=ptrSize(8)**，根本不走 `:520-533` 动态分支。shim 的 `shim_spacebase_const_size`（ghidra_disasm_shim.cc:186-199）只在 `known==true`（offset 是真正 AddrSpace* 指针）时改写 size；而 0x1b1/0x1a1 不是指针→known=false→不改写→保留 C++ raw_size。因此 candidate=4 **最可能源于 C++ SLEIGH 原生发射 size=4（引擎语义分歧），而非 shim 改写**。判别器候选：不能用「是否已知 space 指针」区分（两者都不是），需用「该 const 是否 ptrSize 宽的返回地址/地址常量」——即按 opcode+mnemonic 或按「非动态且模板声明 ptrSize」判定，但 C++ 侧拿不到 Java 模板声明，故实际信号需探针确认 C++ raw_size 究竟是 4 还是 8。

## 2. 证据（探针输出）
- B1 x86-64 pair1：0x3 POP LOAD op#1 golden `(const,0x1b1,8)` vs cand `(s0,0x1b1,4)`；RET 两侧 8。
- B1 ARM pair1：0x8 stmdb / 0x10 ldmia op#1 golden `(const,0x1a1,8)` vs cand `(s0,0x1a1,4)`。
- Java `generateLocation` PcodeEmit.java:436-449（size 取自模板）；`generatePointer` :457-471（动态 size=hand.offset_size）；动态分支 :516/:528/:562。

## 3. 对设计 §7 三问的回答
1. 信号：非「是否已知 space 指针」（0x1b1/0x1a1 都不是）；应为「const 是否 ptrSize 宽的地址/返回常量」，C++ 侧需探针确认 raw_size。
2. 不建议新增 mnemonic 白名单（脆弱）；倾向按「非动态 + 模板 ptrSize」但需 C++ 探针佐证。
3. commit 切分：每架构一个 commit。

## 4. 风险与修正建议
- 最大风险：判别器未 100% 钉死，若 C++ raw_size 本就是 4，则修复点在「让 shim 按架构 ptrSize 加宽 const」而非收窄逻辑；需先跑只读探针打印 C++ vars[i].size。
- 建议：设计 §3 增加「探针确认 C++ raw_size」为 step 0。

## 5. 核验状态
已确认：Java size 来源（模板声明）、动态路径写死 4、0x1b1/0x1a1 非指针。未确认：C++ 侧 raw_size 实测值（需探针，属产品代码调查→subagent 后续任务）。
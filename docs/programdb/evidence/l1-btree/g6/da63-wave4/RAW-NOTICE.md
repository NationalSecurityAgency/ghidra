# raw/ 冻结声明（禁止直接转抄旧值）

本目录 `raw/` 下的 58 个文件是从源会话
`C:\Users\qiang\Documents\Trae-CN\temp_20261201_01` **按字节复制**的原始产物，
SHA256 见 `raw/MANIFEST.tsv`。**任何编辑都会破坏哈希与 C1 可复核性，禁止修改。**

其中两份源文档含已订正的旧值，阅读或引用时必须先看 `../PROVENANCE.md`：

| 旧值 | 出现位置 | 订正后的口径 |
|---|---|---|
| GC 增量 `+0.831 s` | `da63-wave4-evidence.md` §4.4/§2.4、`window-abi-plan.md` §3.1 | **转引、未复现**。按 `gc-off.txt`/`gc-on.txt` 原始事件求和为 **0.361 s**（全部暂停）/ 0.249 s（仅 GC Pause）。不得再写 0.831 为实测。 |
| native `4.08 s` | `da63-wave4-evidence.md` §4.4、`window-abi-plan.md` §3.1 | **转引、未逐桶复算**。同文档分桶和为 4.68 s，ETW 交叉为 4.15 s。引用需注明三者不等。 |
| `2.90 s`（窗口 ABI） | `window-abi-plan.md` §0/§3 | `[推算]+[假设]`，zero-cost removal；按原始 GC 口径重算为 **3.37 s**，区间 2.90–3.37 s。 |
| `7.17 s`（native 归零） | `da63-wave4-evidence.md` §4.4 | `[推算]`，含"native+GC 同时归零"这一不可能前提；按原始 GC 口径重算为 **7.64 s**，区间 7.17–7.64 s。 |

引用规则以 `../PROVENANCE.md` §7 为准。两份源文档保留原样，是为了让复核者能看到
"当时写的是什么"与"现在按原始文件算出来是什么"的差异，不是为了继续传播旧值。

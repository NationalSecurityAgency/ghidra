# L1 范围审计：已明确部分对齐最终目标

日期：2026-11-27（Asia/Tokyo）
性质：**审计**。回答"已明确的 L1 范围是否过时/错误"。
最终目标（m01857 选 B）：Ghidra → Rust-native 为主、Java 退兼容壳；A 模式 = Java 宿主 + FFM downcall Rust（m07638）。
结论：**6 处需修（2 处错误、4 处过时）**，已就地修正；其余 4 项核对无误。

---

## 1. 审计表

| # | 位置 | 原文 | 判定 | 修正 |
|---|---|---|---|---|
| 1 | `docs/programdb/db-api-surface.md:89` | 「`Table` / `DBRecord` 公开 API 做门面」 | **错误**（与同文 §4 关键发现 4 自相矛盾） | `Table` 做门面；**`DBRecord` 留 Java 侧做值对象**（按字段读写、使用面最大，避免每次字段访问穿 FFM） |
| 2 | `docs/programdb/db-api-surface.md:89` | 「包内私有的节点类整体替换」 | **过时**（未反映 DA32 分层） | 补「**change-map 源留 Java**（DA32：open 周期程序库走 Java） |
| 3 | `docs/programdb/db-api-surface.md:96` | 「JFR 性能对比，不得出现明显退化」 | **过时**（JFR 放大绝对值） | 「**无 JFR** 交替跑；干净基线 42.7 s；**门槛 ≤+5% ⇒ ≤+2.1 s（DA46 已定）**」 |
| 4 | `docs/programdb/design/l0-buffer-layer-design.md:19` | 「不动 `db` 包（Table、B+ 树、DBRecord 等），这是 L1 的范围」 | **过时**（DA32 后 `BufferMgr` 已是门面、`JavaBufferMgr` 长期保留） | 追加限定：L0 的不动是阶段性的，DA32 后已部分改动 |
| 5 | 协调者上轮口述 | 「L1 = 包内私有节点类整体替换」 | **错误**（层级混淆） | L1 = **存储层**（B+ 树 / Table 引擎）；**L2 = 语义层**（manager / adapter） |
| 6 | 协调者上轮口述 | 「`DBRecord` 公开 API 保留为门面」 | **错误** | 同 #1 |

## 2. 核对无误的 4 项

| 项 | 内容 | 出处 |
|---|---|---|
| L0 对象 | `db.buffers` 块存储 + `.gbf` 读写；`BufferFile`/`BufferMgr` 签名作门面，上层 70 个 `db` 类不动 | `db-api-surface.md` §5 |
| 远程 / RMI | 留 Java，只把其下层本地文件换成 Rust | 同上 |
| 验收门禁 5 条 | DB 自带 22 测试全绿 / 上层模块全绿 / `.gbf` 双向 / 真实工程导出比对 / 性能不退化 | 同上（第 5 条已按 #3 修正） |
| R1 版本化源 | `LocalManagedBufferFile` + change-map 整实例回退 Java，属 L1 范围 | `MVP-ACCEPTANCE.md:159` |

## 3. 与最终目标的对齐检查

| 最终目标要素 | L1 范围是否对齐 |
|---|---|
| Rust-native 为主 | ✅ L1 把 B+ 树/Table 引擎（存储层）迁 Rust |
| Java 退兼容壳 | ✅ `Table` 门面 + `DBRecord` 值对象 + 远程/RMI 留 Java |
| A 模式（Java 宿主 + FFM downcall） | ✅ L1 仍是 downcall 形态；**ABI 粒度已定案**：逐条记录级 + 迭代器创建带回首页（DA45） |
| 路线 3（冻结接缝 → 垂直切片） | ✅ L0 已收口，L1 是第 2 片 |

## 4. 原"仍未明确"5 项 —— **已全部解决（DA39/DA41/DA45/DA46）**

| 项 | 结论 | 依据 |
|---|---|---|
| 1. ABI 粒度 | **逐条记录级 + 迭代器创建时带回第一页**；不做批量 ABI；不上移 manager/adapter | DA45（原型实测含编解码 124–135 ns/次 ≤ 0.78 µs 预算）、DA41（ΣN=4,972,249 < 5M，边界不触发） |
| 2. 是否必含 `DBBuffer` / `ChainedBuffer` | **必含**（D 组 0.36M 不可消除、全是字节级） | DA39（D 组 5.91%）、DA45 |
| 3. G6 口径 | L0 记 FAIL 已知不再修；**L1 原样迁来作硬门禁** | DA46（用户 m12096） |
| 4. 性能门槛数值 | **≤+5%（基线 42.7 s ⇒ ≤+2.1 s），导入与打开双周期都测** | DA46 |
| 5. 批量/零拷贝是否 L1 硬前提 | **否**（原型实测逐条已达标，批量无必要） | DA45 |

> 原文（保留以便对照）：1 由 `s-l1probe` 实测决定；2 取决于 D 组占比；3 用户裁决；4 沿用 ≤+5% 或按 `c_allow` 重定；5 `l0-perf-opt-plan.md` R5 曾写"唯一有量级收益的路"。

## 5. 教训

- **同一文档内也可能自相矛盾**：#1 的错误就在 `db-api-surface.md` 内部（§4 说留 Java、§5 说做门面）。跨文档引用前先在**同一文档内**对一遍。
- **L0/L1/L2 层级必须写死**：L0=块存储 buffer、L1=存储层 B+树/Table、L2=语义层 manager。混用会让"范围"看起来定了其实没定。
- **"不动"是阶段性的**：DA32 之后 `BufferMgr` 已变门面，早期"不动 db 包"的表述必须带日期与阶段限定。
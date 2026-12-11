# LS-2 code-M3-6 归并消费（DA126）结果

日期：2026-12-11　分支：`l2/code`　决策：DA126
规格：`docs/programdb/design/l2-code-m3-mem-interface.md` §2（DA123 修订坐标）

## 1. 交付

| 项 | 结果 |
|---|---|
| 内核纯逻辑 | `code.rs`：`pick_merge_next`（候选挑取：key 升序、rank 破平局、恢复点严格之后仍可选）+ `merge_starts`（三路物化参考实现，仅测试用）；rank 0=指令 < 1=数据 < 2=内存 |
| FFI（追加 1 个导出） | `gn_code_unit_merge_page`：无状态分页——每行 3 次 `read_one` 定位探针 + 投影段快照（复用 DA125 的 `initialized_segments_snapshot`），cap+1 探针定 has_more，resume=(key,rank) 唯一定位不丢行；`expected_gen` 钉住投影代次（`u64::MAX` 跳过），代次变动整页拒绝 |
| 头文件 | **226 声明 = 226 导出**（`gn_code_*` 35=35；`tests/abi_declarations.rs` 双向对拍绿——注意扫描器要求 `#[no_mangle]` 紧邻签名，属性顺序已对齐） |
| Java 绑定 | `NativeCodeView.unitMergePage`（`UnitRow`/`MergePage` 记录）→ `NativeCodeAdapter.mergedUnitRows/MergedRow`（适配器外类型不泄漏，门禁 `native-view-single-adapter` 仍绿） |
| 迭代器接线 | `CodeUnitRecordIterator` 新增合并行走（构造器接收已合并行列表）：`findNext` 按 contains 不推进表头、缓存未定义回退、对象经 cache 取（身份语义不变）逐条复刻旧两路合并；内存行只跳过不发射（地址集成员仍来自 `addrIt`） |
| 入口守卫 | `CodeManager.getCodeUnits` 双入口仅 forward + 单区间集 + 无跨界条目（setMin 处指令/数据起源核查）+ 合并取数全程成功（代次钉住）时走合并路径；其余一律整条旧路径，永不混杂 |

## 2. 验证（2026-12-11 当场复跑）

| 套件 | 结果 |
|---|---|
| `cargo test --offline` | **604 passed / 0 failed**（lib 556；新增纯逻辑 4 例 + FFI 集成 1 例：真表+真投影镜像合并、分页续传拼接、代次拒绝、bm=0 退化、反界拒绝） |
| `check-header-exports.ps1` / `verify-code-m1.ps1` | **226=226 PASS** / **15/15 PASS**（`gn_code_*` 35=35） |
| `:DB:test` 全量（init） | **548 / 0 / 0 / 8** |
| `:Base:test` 三类（init） | **47 / 0 / 0 / 0**，含等价用例 `testMergedCodeUnitSequenceMatchesLegacyMerge`：同一 Toy 程序（指令×2 + 定义数据 + 缓存未定义间隙）上旧路径与合并路径序列逐条相等（含长度）；set 起点落在指令内部时公开入口序列与旧路径逐条相等（守卫回退整条旧路径） |
| 交叉打开矩阵复跑 | **RESULT PASS**（3 腿 5 比较点 EQUAL 保持；脚本 native 腿补 `nativeMem.enabled=true` 使语料腿走投影段合并；复跑 summary 见本目录 `cross-open-summary-20261211.txt`，DA121 的 RESULT/summary 已原样恢复不覆盖） |

## 3. 限制登记（归并路径现状）

- **仅 forward**：反向迭代仍走旧路径（内核合并单向升序）。
- **仅单区间集**：多区间地址集走旧路径；跨界条目（setMin 落在单条指令/数据内部）走旧路径。
- 内存行本代只参与排序不发射单元：地址集成员仍由 Java `addrIt` 给出，
  故 mapped span 不进投影这一限制不影响本代走读正确性（控制面在 Java）。
- 无状态探针每行 3 次定位读：正确性优先的明示取舍；后续热点出现时再换游标流式。
- `nativeCodeRowCodec` 默认仍关，本批不翻默认（另行裁决）。

至此 M3 的 14 条全部收口（完成 10、取消 1、降级收口 1、移出本片 2），
code 片按 DA123 修订后范围**完成**，限制如上登记。合入 master 后在 master 侧更新 `STAGE-INDEX`。

# LS-2 code-M3-6 投影交付（DA123 路线 C / DA125）结果

日期：2026-12-11　分支：`l2/code`（合并 master `b8ff7592` 后接续）　决策：DA123（路线裁定）、DA125（本批登记）
计划：`docs/programdb/design/l2-code-m3-mem-interface.md` §2（坐标按 DA123 修订）

## 1. 交付

| 项 | 结果 |
|---|---|
| Rust ABI（追加 4 个导出） | `gn_mem_set_block_addr` / `gn_mem_set_span_keys` / `gn_mem_initialized_generation` / `gn_mem_initialized_iter`；头文件 **225 声明 = 225 导出**（master 合并后 221 + 4） |
| 内核语义 | `MemStore` 新增 `generation`（每次镜像突变递增）、`block_addr`（space/base/perm）、`span_keys`（每 span 一对不透明键区间，与镜像条目同序）；`put_image`/`detach` 清除被替换块的投影事实，代次只在有镜像被移除时递增 |
| 键边界 | 键区间完全由 Java 以 `AddressMapDB.getKey` 算出（首字节、末字节 +1）；内核只存储/排序/比较，**无任何键算术**、无 `gn_mem_key_*`（DA123 裁决二） |
| 已初始化口径 | 只出 Buffer / FileBytes span；BitMapped/ByteMapped/Uninitialized 不出（与读路径拒绝 mapped span 同口径） |
| Java 绑定 | `db.NativeMemoryView`：`InitSegment` 记录 + `setBlockAddr`/`setSpanKeys`/`initializedGeneration`/`initializedSegments`（代次守卫的 count→fetch，3 次重试上限，段数上限 100 万防腐） |
| Java 推送点 | `MemoryBlockDB.pushNativeImage` 成功后 `pushNativeProjectionKeys`：按 `subs` 顺序逐条算键区间随附推送；失败只吞异常（投影缺席、读路径不受影响），内核侧清除保证不会出陈旧区间 |
| 测试开关注记 | 投影登记随原生镜像推送发生；`docs/programdb/tools/native-code.init.gradle` 补 `ghidra.db.nativeMem.enabled=true`（该脚本原缺此开关，程序级用例首跑时代次为 0 而定位） |

## 2. 验证（2026-12-11 当场复跑）

| 套件 | 结果 |
|---|---|
| `cargo test --offline` | **595 passed / 0 failed**（lib 551，其中本批新增 4：布局、排序服务、代次与 reload 清键、拒绝路径） |
| `check-header-exports.ps1` | **225 = 225 PASS** |
| `verify-code-m1.ps1` | **15/15 PASS**（`gn_code_*` 仍 34=34；abi-append-only 基线为合并基 `b8ff7592`） |
| `:DB:test -I native-code.init.gradle`（全量） | **548 tests / 0 failures / 0 errors / 8 skipped**（含 `NativeMemoryViewTest` 新增 2 例：投影布局与服务/清除） |
| `:Base:test` 三类（init） | **46 / 0 / 0 / 0**（`CodeManagerTest` 42，含新增程序级等价用例见下） |

程序级等价用例 `CodeManagerTest.testInitializedProjectionMatchesAddressMapKeys`：
解析触发原生读推送后，投影段集合覆盖 Toy 块键区间
`[getKey(0x1000), getKey(0x2fff)+1)` 的首尾、按 keyLo 升序且互不重叠、每段
`keyHi-keyLo == offHi-offLo`、`spaceId` 与默认空间一致。

## 3. 未完成（不宣称 M3-6 / code 片完成）

- **归并消费未实施**：`gn_code_unit_merge` 与 `CodeUnitRecordIterator` 退化为「取内核行造对象」
  属下一批；本批只交付投影与代次两个前置（接口规格 §2.3）。
- **全语料门禁**：合并序列等价（§2.4 判据 1–3）与 M3-10 矩阵复跑，归并实施时一并做。
- 已知限制：mapped span 不进投影（overlay 块第三路数据源届时仍走 Java，或按判据 2 的
  覆盖语料裁定）；段数 >100 万时 Java 侧返回空并记 INTERNAL（防腐上限，非语义上限）。

在归并实施前，code 片**不能**宣称完成；剩余仅 M3-6 归并一批。

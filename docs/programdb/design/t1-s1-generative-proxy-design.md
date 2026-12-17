# T1 S-1 设计：生成式 proxy（§4.6 落地）

日期：2026-12-17（Asia/Tokyo）
状态：**草案（设计定稿待 owner 裁决）**——本文只定 S-1 的签名来源、清单格式、生成器架构、确定性判据、迁移与共存方式、CI 门禁与失败处理；**不改产品代码、不改开关默认、不改 `.gbf` 布局、不排期**。
依据：`t1-target-spec.md` §4.1/§4.5/§4.6/§6.4/§9.1 第 1 项（DA172）；`t1-ls1-closeout-spec.md` §3 C2/C9；`rust-core-boundary-contract.md` §10.6；本轮 C7/C9/C10 裁决（默认切原生、双层门禁、测试旁路包内可见）；DA198（原 DA194，因与 LS-1 C10 重号改号）。
关系文档：`docs/programdb/tools/check-thin-shell.ps1`、`docs/programdb/tools/check-header-exports.ps1`、`docs/programdb/tools/thin-shell-exemptions.md`、`docs/programdb/evidence/rust-core/c2/CONTRACT.md`。
路径约定：`docs/...`、`Ghidra/...`、`native/...` 为仓库根相对；无前缀文件名指本目录（`docs/programdb/design/`）同级文档。

---

## 0 一句话

把"签名清单"从源码/人工维护改成**从编译后字节码一次性冻结的版本化清单**，把"壳实现"从手写改成**由同一清单驱动的确定性生成**：生成物入库、重跑逐字节 diff 为空、未开通签名显式失败；已有手写壳通过 `conform → generate` 分级迁移，不与生成物争同一份源码。

## 1 现状与目标

### 1.1 现状（证据）

| 事实 | 证据 |
|---|---|
| 无字节码签名清单：`program.model` 176 个 interface 的签名只存在于源码，没有被机器可读的快照 | [t1-target-spec.md:123](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L123)、[:339-345](file:///workspace/ghidra-0bty0uh9/docs/programdb/design/t1-target-spec.md#L339-L345)（DA172 实测口径） |
| 无生成器：LS-1 壳全部手写，`MemoryMapDB.java` 3,215 行、`MemoryBlockDB.java` 1,456 行 | [MemoryMapDB.java](file:///workspace/ghidra-0bty0uh9/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java)、[MemoryBlockDB.java](file:///workspace/ghidra-0bty0uh9/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryBlockDB.java) |
| 无"重跑 diff 为空"门禁：C2 门禁自认该条留给生成器工具链 | [c2/CONTRACT.md:104](file:///workspace/ghidra-0bty0uh9/docs/programdb/evidence/rust-core/c2/CONTRACT.md#L104) |
| 现有门禁只覆盖薄壳形态与导出一致性，不覆盖"签名是否与原版逐字一致" | [check-thin-shell.ps1:43-47](file:///workspace/ghidra-0bty0uh9/docs/programdb/tools/check-thin-shell.ps1#L43-L47)、[check-header-exports.ps1](file:///workspace/ghidra-0bty0uh9/docs/programdb/tools/check-header-exports.ps1) |

### 1.2 目标（S-1 出口）

1. 一份入库的、带版本的**签名清单**，覆盖 §4.1 的签名面（LS-1 先覆盖内存域，二期扩展全量）。
2. 一个**确定性生成器**：由清单产出 Java 壳与 Rust 侧桩；同一输入任意机器、任意两次运行逐字节相同。
3. 一条**可机械复跑的门禁**：`--check` 同时校验（a）编译产物与清单无漂移、（b）生成物与重跑结果逐字节相同。
4. 一条**迁移路径**：手写壳不推倒重来，按 `conform → generate` 分级切换；切换前后行为由 O1–O7 判据把守。
5. 一条**失败策略**：未开通/未映射/不支持的签名在产品内显式失败，禁止静默回退；例外必须登记终态归属。

### 1.3 不做什么

- 不生成方法体语义：生成体只允许编组、一次 FFI 调用、错误码→异常映射、句柄记账（§4.5-1）。
- 不把 `NativeMemoryView`/`NativeMemBindings`/`MemSliceOracle` 生成化：它们是 §4.6.2 允许的手写编组工具类。
- 不重写接口（interface）本身：接口已是签名面，S-1 只冻结与校验。
- 不改既有 306 个 `gn_*` 导出与 `ghidra_native_db.h`：生成桩走独立头文件。

---

## 2 关键决策（摘要）

| # | 决策 | 理由 | 后果 |
|---|---|---|---|
| **D1** | 签名来源＝**编译后字节码**，采集器用 **JDK 25 内置 `java.lang.classfile`**（JEP 484），不引入 ASM | §4.6.1 明确"字节码是编译器归一化后的确定形态"；JDK 25 已在构建要求内，零第三方依赖；ASM 只在 `Features/FileFormats` 声明，跨模块借用会把工具绑到无关模块 | 生成器可用单/多文件源码启动，CI 不需要额外依赖解析 |
| **D2** | 清单**一次冻结后即权威**：初次由基线字节码生成，之后生成与校验都以清单为准，不再读活动源码 | 解决"生成物反过来成为输入"的自举循环；源码只作人工复核 | 清单必须入库、带 hash、评审签名变更 |
| **D3** | 清单格式 `ghidra.proxy.manifest/1`：**canonical JSON + SHA-256**，固定排序、固定字段序、无时间戳/绝对路径 | 重跑 diff 为空的前提 | 任何非确定字段都会让门禁永久红 |
| **D4** | 生成器三种模式：`--emit`（写生成物）、`--check`（比较生成物）、`--verify-classes`（字节码 vs 清单）；三者共用同一内存模型 | 一个模型三种视图，避免"生成逻辑"与"校验逻辑"分叉 | CI 跑 `--check` + `--verify-classes` |
| **D5** | 迁移采用 **Mode B：生成壳继承手写基类**（API 面在生成类，内部状态/包内方法在基类）；Mode A（整类生成）只用于无状态新类；Mode C（`conform`）用于未迁移的存量类 | LS-1 的 `MemoryMapDB`/`MemoryBlockDB` 有大量包内协作与构造期状态，整类重写不可控；继承式把"签名面"与"内部结构"分开 | 需要一次 `MemoryMapDB → MemoryMapDBBase + 生成 MemoryMapDB` 的迁移提交 |
| **D6** | Rust 侧生成物独立：`src/generated/proxy_dispatch.rs` + `include/ghidra_native_proxy.h`，**不改** `ghidra_native_db.h` | 保持既有导出的 append-only 纪律与 `check-header-exports.ps1` 语义 | 生成符号冲突＝硬失败（`E_EXPORT_COLLISION`） |
| **D7** | 未开通签名**生成即显式失败**（`throw new UnsupportedOperationException("T1 proxy not wired: <id>")`），不生成 Java 语义分支 | §4.6.4；C7 后产品无 Java 回退 | 生成物在薄壳门禁下天然零命中（无分支/循环/`db.*`） |
| **D8** | 例外表 `proxy-exceptions.json`：每个不支持构造/未映射类型必须登记 owner、原因、终态归属、解除条件；**stale/未使用条目即失败** | 落实约束 5；防止"跳过即完成" | 例外与 C9 豁免表同构，可审计 |
| **D9** | 生成文件角色固定为 `generated`：薄壳门禁对其**零容忍**（R1–R7 全 0），且不进入 C9 棘轮基线 | 生成物按构造就应是薄壳；若命中即生成器缺陷 | C9 基线只覆盖手写基类/编组工具，读数更真实 |
| **D10** | 生成器内核对 **source-kind 中立**：共享模型为 `CallableEntity`，输出走 `Backend` SPI，校验走 `Verifier` SPI；S-1 一期只实现 Java/Rust 两个后端与 Java 字节码校验器，**不产出 T3 制品** | DA198：T3 暂缓且其硬要求已并入 T2；提前建 C 后端无验收对象，且容易把 Java 形状冻进 T3 公共 ABI | T3 解冻时只加 `CHeaderBackend`/`AbiVerifier`，不改现有清单与生成物（详见 §13） |

---

## 3 签名来源与清单

### 3.1 采集对象

以 Gradle 编译产物为准（不读源码）：

| 层 | 采集范围（S-1 一期 = LS-1 内存域） | 说明 |
|---|---|---|
| 接口面 | `ghidra.program.model.mem.*`（`Memory`、`MemoryBlock`、`MemoryAccess`、异常类型等） | §4.1 的签名镜像主体 |
| 实现面 | `ghidra.program.database.mem` 的 public 类/接口（`MemoryMapDB`、`MemoryBlockDB`、`MemoryMapDBAdapter`、`MemoryMapDBAdapterV3`、`FileBytes`、`ByteMappingScheme`、`MemoryBlockSourceInfoDB` 等） | §4.1 要求 public 类签名保留 |
| 注入面（二期） | `GhidraScript` 的 `protected GhidraState state;`、`protected Address currentAddress;` | 字段是签名面，proxy 必须是真类 |
| 回调/扩展点（二期） | `TaskMonitor`、`MessageLog`、`DomainObjectListener`、`Analyzer`、`Loader`、`Exporter` | §4.1 最后一条 |

不采集：`db.NativeMemoryView`、`db.NativeMemBindings`、`MemSliceOracle`、`NativeImageSources`、`JavaMemBlockStructureOracle`（后者 C7 后迁测试树）。它们登记为 `marshalling`/`evidence` 角色，不生成。

采集命令（示意）：

```text
java docs/programdb/tools/proxygen/ProxyGen.java --emit-manifest \
  --classes Ghidra/Framework/SoftwareModeling/build/classes/java/main \
            Ghidra/Framework/DB/build/classes/java/main \
  --include ghidra.program.model.mem.**,ghidra.program.database.mem.** \
  --out docs/programdb/proxy/manifest/ls1-memory-v1.json
```

### 3.2 采集口径（逐项）

| 项 | 来源 | 存否 |
|---|---|---|
| 类修饰符、父类、接口表 | `access_flags`/`super_class`/`interfaces` | 存 |
| 泛型签名 | `Signature` 属性（类/方法/字段） | 存，逐字 |
| 方法描述符、名称、修饰符 | `method_info` | 存 |
| `throws` | `Exceptions` 属性 | 存 |
| 注解（含值） | `RuntimeVisible/InvisibleAnnotations` | 存描述符与值；缺省值不补 |
| 参数名 | `MethodParameters` | 有则存，无则记 `null` |
| 默认方法 | `ACC_ABSTRACT` 缺失且属于接口 | 存 `default:true` |
| 桥接/合成方法 | `ACC_BRIDGE`/`ACC_SYNTHETIC` | 存；生成时按 javac 规则重放并由 `--verify-classes` 校验 |
| 常量字段 | `ConstantValue` | 存 |
| 内部类/枚举/record | `InnerClasses`、`Record` | 存（record 的组件即签名面） |
| 代码体 | `Code` | **不存**（S-1 不生成语义） |

> 明确排除：调试信息（`LineNumberTable`/`LocalVariableTable`/`SourceFile`）、常量池顺序、文件大小。这些是"同一签名的不同表示"，纳入会破坏确定性。

### 3.3 清单格式

```json
{
  "format": "ghidra.proxy.manifest/1",
  "generator": { "name": "proxygen", "version": "1.0.0", "jdk": "25" },
  "source": { "kind": "bytecode", "apiSet": "ls1-memory", "frozenAt": "s1-baseline" },
  "entries": [
    {
      "fqn": "ghidra.program.model.mem.Memory",
      "kind": "interface",
      "modifiers": ["public", "abstract", "interface"],
      "signature": null,
      "super": "java.lang.Object",
      "interfaces": [],
      "members": [
        {
          "kind": "method",
          "name": "getBytes",
          "descriptor": "(Lghidra/program/model/address/Address;[BII)I",
          "signature": null,
          "modifiers": ["public", "abstract"],
          "throws": ["ghidra.program.model.mem.MemoryAccessException"],
          "annotations": [],
          "parameters": ["addr", "dest", "dIndex", "size"],
          "default": false,
          "bridge": false,
          "synthetic": false
        }
      ]
    }
  ],
  "sha256": "<canonical-bytes 的 SHA-256>"
}
```

规则：

1. `entries` 按 `fqn` 的 Unicode 码点升序；`members` 按 `(kind rank, name, descriptor)` 升序；`kind rank`：`field` < `constructor` < `method` < `nested`。
2. 字段序固定（如示例），不写 `null` 之外的省略；数组保持声明顺序（`interfaces`、`throws`、`annotations`）。
3. 编码 UTF-8 无 BOM、LF、2 空格缩进、文件末换行；不写生成时间、主机名、绝对路径、commit id。
4. `sha256` 计算范围＝去掉 `sha256` 字段后的 canonical bytes；生成器与门禁各自独立计算并比对。
5. 版本策略：`format` 破坏性变更必须升 `/2` 并提供迁移脚本；生成器遇到未知 `format` 直接退出（`E_MANIFEST_VERSION`），不猜测。

### 3.4 冻结与更新

- **冻结基线**：S-1 开工时在 `s1-baseline` 提交上构建一次，产出 `ls1-memory-v1.json` 并入库；此后该文件是签名权威。
- **变更流程**：任何签名变更必须先改清单（评审 diff），再由生成器重生成；**禁止**"先改源码再让清单跟随"。门禁会同时报 `E_SIGNATURE_DRIFT`（源码侧多/少签名）与 `E_GENERATED_DRIFT`（生成物未重生成）。
- **hash 链**：清单 `sha256` 记录在 `docs/programdb/proxy/manifest/INDEX.md`，与 decision-log 的 S-1 发号行互相引用。

### 3.5 与 oracle 的关系

清单采自**产品壳与接口的字节码**，不采测试树 oracle。理由：§4.1 要求镜像的是"原版 API 形状"，产品壳的类声明与 oracle 的类声明一致（同一份源码拆分而来）；C7 之后 oracle 只在测试树，产品清单不应依赖测试树产物。

---

## 4 生成器架构

### 4.1 位置与运行方式

| 项 | 决定 |
|---|---|
| 位置 | `docs/programdb/tools/proxygen/`（`ProxyGen.java` + `model/` + `emit/` + `verify/`），用 JDK 25 多文件源码启动 |
| 运行 | `java docs/programdb/tools/proxygen/ProxyGen.java <mode> ...`；另附 `run-proxygen.ps1` 与 `run-proxygen.sh` 只做参数拼装 |
| 依赖 | 仅 JDK 标准库（`java.lang.classfile`、`java.nio`、`javax.tools` 仅用于生成后语法自检时可选） |
| 构建接入 | `gradle/javaProject.gradle` 增加可选源集 `src/proxyGen/java`（目录不存在则跳过），生成 Java 落该源集 |
| 产物入库 | 清单、`proxy-plan.json`、`type-map.json`、`proxy-exceptions.json`、生成 Java、生成 Rust/头文件全部入库 |

> 生成器的共享模型为 §13.3 的中性 `CallableEntity`；`JavaBytecodeSource`/`JavaBackend`/`RustBackend` 只是首批实现。T3 的 ABI 后端不在本期范围（DA198）。

### 4.2 输入

| 输入 | 作用 | 必填 |
|---|---|---|
| `manifest/*.json` | 签名权威 | 是 |
| `proxy-plan.json` | 逐类模式（`mirror`/`conform`/`proxy`/`skip`）、目标 Rust 模块、handle 类型、成员级映射（`wire`/`unsupported`/`inherit`） | 是 |
| `type-map.json` | JVM 描述符 → Java 表达式 / Rust 类型 / 编解码方式；未映射类型即失败 | 是 |
| `templates/*.tmpl` | 固定头、类骨架、方法骨架片段（无逻辑） | 是 |
| 编译产物目录 | 仅 `--verify-classes` 与 `--emit-manifest` 使用 | 视模式 |

`proxy-plan.json` 片段：

```json
{
  "format": "ghidra.proxy.plan/1",
  "classes": [
    { "fqn": "ghidra.program.database.mem.MemoryMapDB", "mode": "conform",
      "migrateTo": "proxy", "base": "ghidra.program.database.mem.MemoryMapDBBase",
      "terminal": "T1 LS-1", "flipAfter": "C7" },
    { "fqn": "ghidra.program.model.mem.Memory", "mode": "mirror" },
    { "fqn": "ghidra.program.database.mem.MemoryBlockDB", "mode": "conform",
      "migrateTo": "proxy", "base": "ghidra.program.database.mem.MemoryBlockDBBase",
      "terminal": "T1 LS-1", "flipAfter": "C7" }
  ],
  "members": [
    { "class": "ghidra.program.database.mem.MemoryMapDB",
      "method": "getBytes", "descriptor": "(Lghidra/program/model/address/Address;[BII)I",
      "route": "wire", "wire": "gn_mem_get_bytes_at", "handle": "bm" }
  ]
}
```

### 4.3 输出

| 输出 | 路径 | 说明 |
|---|---|---|
| Java 生成壳 | `Ghidra/Framework/<module>/src/proxyGen/java/<fqn>.java` | 仅 `proxy` 模式类 |
| Rust 分发骨架 | `native/ghidra-native/src/generated/proxy_dispatch.rs` | 非 `#[no_mangle]` 的 `pub fn proxy_<id>(...)`；由手写 `ffi_proxy.rs` 以 `#[no_mangle]` 包一层 |
| 生成头 | `native/ghidra-native/include/ghidra_native_proxy.h` | 仅追加；与 `ghidra_native_db.h` 分离 |
| 生成索引 | `docs/programdb/proxy/generated/INDEX.md` | 每个生成文件的类、模式、清单 hash、成员数 |
| 校验报告 | `build/proxygen/report.json` | `--check`/`--verify-classes` 的机器可读结果 |

### 4.4 生成体模板（唯一允许的形态）

```java
// 生成物，禁止手改。来源：ghidra.proxy.manifest/1 sha256=<hash>
@Override
public int getBytes(Address addr, byte[] dest, int dIndex, int size)
        throws MemoryAccessException {
    return MemoryProxy.getBytes(handle, addr, dest, dIndex, size);
}
```

```java
// 未开通签名：必须显式失败
@Override
public void moveBlock(MemoryBlock block, Address newStartAddr)
        throws MemoryConflictException, AddressOverflowException {
    throw new UnsupportedOperationException(
        "T1 proxy not wired: ghidra.program.database.mem.MemoryMapDB#moveBlock" +
        "(Lghidra/program/model/mem/MemoryBlock;Lghidra/program/model/address/Address;)V");
}
```

约束：

1. 每个方法体最多一条语句（return/throw）或"编组 → 一次调用 → 返回"三段式；不得出现 `if`/`for`/`while`/`switch`/三元。
2. 空值/边界检查若必须存在，放在**编组工具类**（`MemoryProxy`），不放在生成方法体里。
3. 受检异常：由 `MemoryProxy` 按错误码映射抛出，生成方法只声明 `throws`（与清单逐字一致）。
4. 静态方法/常量：在生成类内声明并委托 `MemoryProxy`/基类常量；不得省略（保持 declared surface 等于清单）。
5. 构造器：生成构造器只做 `super(...)` 与句柄赋值；参数校验在基类构造器内。

### 4.5 Rust 侧生成

- 一个清单成员对应一个 `proxy_<sha1(fqn#name#descriptor)[0..12]>` 函数，签名由 `type-map.json` 推导；函数体默认 `return GN_PROXY_UNSUPPORTED;`（显式失败），接线后由手写 `ffi_proxy.rs` 提供实现或转发到既有 `gn_mem_*`。
- 生成头只声明生成的 `gn_proxy_*` 符号；**不重新声明**既有 `gn_mem_*`/`gn_table_*`。
- `check-header-exports.ps1` 扩展为同时核对 `ghidra_native_db.h` 与 `ghidra_native_proxy.h`，两者各自保持"声明数＝导出数"。
- 符号冲突检测：生成前扫描 `native/ghidra-native/src/**` 的 `#[no_mangle]` 与头文件声明，出现同名 → `E_EXPORT_COLLISION`，不生成。

### 4.6 不支持的构造：失败关闭

| 构造 | 处理 |
|---|---|
| 未映射的 JVM 类型 | `E_TYPE_UNMAPPED`，列出描述符与所属成员 |
| 泛型擦除后签名歧义（两个方法同 erasure） | `E_SIGNATURE_AMBIGUOUS` |
| 注解值含 Class/Enum 常量 | 记录为字符串形式；若无法稳定表示 → `E_ANNOTATION_UNSUPPORTED` |
| 接口 default 方法体 | 接口不生成（`mirror`），只校验 manifest |
| 生成类需要但清单未覆盖的包内方法 | `E_PLAN_INCOMPLETE`（必须在基类提供） |
| 签名与清单不一致 | `E_SIGNATURE_DRIFT` |
| 重跑生成物不一致 | `E_GENERATED_DRIFT` |
| JDK 与清单记录不一致 | `E_JDK_MISMATCH` |

任何 `E_*` 都必须非零退出；**禁止**"跳过并继续"。允许的例外只能进 `proxy-exceptions.json`。

---

## 5 确定性（重跑 diff 为空的判据）

1. **输入确定性**：清单、plan、type-map、模板、生成器版本、JDK 版本，六者任一变化都必须体现在输出的 hash 上；生成器把六元组写进每个生成文件的头部注释（`jdk` 与 `generator` 版本，不写日期）。
2. **排序确定性**：所有集合用 `TreeMap`/显式 `Comparator`；禁止 `HashMap` 迭代、`Class.getMethods()` 顺序、文件系统遍历顺序（目录遍历后按路径排序）。
3. **编码确定性**：UTF-8 无 BOM、LF、末尾换行、无尾随空格；不做格式化二次处理（模板即最终形态）。
4. **无环境依赖**：`Locale.ROOT`、固定时区无关（不读时间）、不读环境变量、不读 git 元数据。
5. **`--check` 语义**：在 `build/proxygen/out` 重新生成全部产物，与入库路径逐字节比较；任何差异打印 unified diff 摘要并 `exit 1`。CI 不需要写工作树。
6. **两次运行断言**：门禁同时跑两次 `--emit` 到两个临时目录并互比，防"单次成功、二次漂移"（成本低，保留）。
7. **JDK 锁定**：清单记录 `jdk:"25"`；运行时 `java.specification.version` 不一致 → `E_JDK_MISMATCH`。升级 JDK 必须重生成清单并单独提交、单独评审。

---

## 6 与现有手写壳的迁移与共存

### 6.1 三种模式

| 模式 | 源码归属 | 生成物 | 校验 |
|---|---|---|---|
| **C `conform`** | 手写类保留（`src/main/java`） | 无 | 编译后字节码的 **declared public/protected 面** 必须等于清单；薄壳门禁照常治理方法体 |
| **B `proxy`（继承式）** | 手写基类 `XxxBase`（包内可见）＋生成类 `Xxx`（`src/proxyGen/java`） | Java 壳 + Rust 桩 | declared 面等于清单；生成体零分支；基类不得声明任何 public/protected API 成员 |
| **A `proxy`（整类）** | 无手写 | Java 壳 + Rust 桩 | 同上；仅用于无状态新类 |
| **M `mirror`** | 接口/注解原样 | 无 | 接口字节码 declared 面等于清单 |

> Mode B 的边界规则：`XxxBase` 只允许 `private`/包内字段与包内方法、构造器；凡是清单里的 public/protected 成员，必须由生成类声明。这样 `--verify-classes` 的比较口径唯一（declared 面），不依赖继承展开。

### 6.2 LS-1 类清单与目标模式

| 类 | 当前 | 一期模式 | 切换条件 |
|---|---|---|---|
| `ghidra.program.model.mem.*` 接口 | 原版 | `mirror` | 立即 |
| `MemoryMapDB` | 手写 | `conform` | C7 落地（无 Java 语义）后切 Mode B |
| `MemoryBlockDB` | 手写 | `conform` | C7 后切 Mode B |
| `MemoryMapDBAdapterV3` | 手写 | `conform` | C8/C11 后切 Mode B（建块行写下沉后） |
| `MemoryMapDBAdapter`/`V0..V2` | 手写 | `conform` | 保持（历史版本适配器） |
| `FileBytes`/`FileBytesAdapter*` | 手写 | `conform` | 维持；值/适配语义，不生成 |
| `ByteMappingScheme` | 手写 | `conform` | 值对象，保留 |
| `SubMemoryBlock` 家族 | 手写 | `skip`（内部） | 不在 §4.1 public 签名面 |
| `NativeMemoryView`/`NativeMemBindings`/`MemSliceOracle`/`NativeImageSources` | 手写 | `skip`（`marshalling`/`evidence`） | §4.6.2 允许手写 |
| `GhidraScript` 字段、回调/扩展点 | 原版 | 二期 | S-1 二期 |

### 6.3 迁移步骤（每个类同一套动作）

1. `--emit-manifest` 冻结该类当前字节码，写入清单并 review。
2. 该类置 `conform`：先让 `--verify-classes` 绿（证明"现状＝权威签名"）。
3. C7 完成后做一次**无语义拆分**：把包内状态/构造逻辑下沉到 `XxxBase`（纯搬移，不改行为），`Xxx` 暂留 public 方法转发基类；此步 `conform` 仍绿。
4. 置 `proxy` 并 `--emit`：生成 `Xxx`，删除手写 `Xxx`，保留 `XxxBase`；生成体一律 `unsupported` 起步。
5. 按 plan 逐成员 `route: wire`，每接一个成员补一条 O2/O3 用例；未接成员保持显式失败。
6. 全部 wire 完成后，该类在薄壳门禁中按 `generated` 角色零命中，C9 基线移除该类。

### 6.4 回滚

- 每个类是独立提交：回滚＝恢复手写 `Xxx` 并删除生成 `Xxx`（`proxy-plan.json` 改回 `conform`）。生成物入库使回滚是普通 `git revert`，不依赖工具重跑。
- 清单回滚同理：恢复上一版清单 hash，重生成。

---

## 7 CI 门禁接入

### 7.1 新增 job：`proxygen-gate`

```yaml
name: Proxy Generation Gate
on: [pull_request, push]
jobs:
  proxygen:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: actions/setup-java@v5
        with: { distribution: temurin, java-version: '25' }
      - run: ./gradlew --offline :SoftwareModeling:compileJava :DB:compileJava
      - name: manifest vs bytecode
        run: java docs/programdb/tools/proxygen/ProxyGen.java --verify-classes \
               --plan docs/programdb/proxy/proxy-plan.json \
               --manifest docs/programdb/proxy/manifest/ls1-memory-v1.json \
               --classes Ghidra/Framework/SoftwareModeling/build/classes/java/main \
                         Ghidra/Framework/DB/build/classes/java/main
      - name: regeneration diff
        run: java docs/programdb/tools/proxygen/ProxyGen.java --check \
               --plan docs/programdb/proxy/proxy-plan.json \
               --manifest docs/programdb/proxy/manifest/ls1-memory-v1.json \
               --out build/proxygen/out
      - name: thin shell on generated
        run: pwsh docs/programdb/tools/check-thin-shell.ps1 -Mode Strict -GeneratedOnly
```

设置：与 C9 的 `thin-shell-gate`、既有构建并列作为 required check。

上例的校验器是 `--source-kind java-bytecode` 的实例；T3 的 `nm -D`/`offsetof` 校验走同一 `Verifier` SPI，见 §13.3.3。

### 7.2 与 C9 的分工

| 门禁 | 判什么 | 失败含义 |
|---|---|---|
| C9 `check-thin-shell.ps1` | 手写壳的语义残留（A 类归零 + 全壳棘轮） | 有人往手写壳里加语义 |
| S-1 `ProxyGen --check` | 生成物与清单一致、重跑 diff 为空 | 有人手改生成物，或改源码未重生成 |
| S-1 `ProxyGen --verify-classes` | 编译产物签名＝清单 | 签名漂移（漏改/多改签名） |
| `check-header-exports.ps1` | 两个头文件的声明数＝导出数 | 导出与头文件不一致 |

生成的 Java 文件在 C9 中角色为 `generated`：**R1–R7 必须全 0**；若命中，判为生成器缺陷并阻断（不允许把生成文件加进豁免表）。

### 7.3 文件路径与管道跨平台

- 生成器全部用 `Path`/正斜杠，不写 `\`。
- `check-thin-shell.ps1` 在 C9 中已要求路径归一；S-1 新增 `-GeneratedOnly` 复用同一套归一逻辑。
- 生成物比较用字节比较，不做 `git diff` 文本比较（避免 autocrlf 干扰）。

---

## 8 失败与例外处理

### 8.1 错误码

| 码 | 触发 | 处置 |
|---|---|---|
| `E_MANIFEST_MISSING` | 清单不存在 | 先 `--emit-manifest` 并评审 |
| `E_MANIFEST_VERSION` | `format` 未知 | 升级工具或迁移清单，禁止猜 |
| `E_MANIFEST_HASH` | 清单内容与 `sha256` 不符 | 清单被手改，恢复并重生成 |
| `E_SIGNATURE_DRIFT` | 字节码 declared 面 ≠ 清单 | 改源码或改清单，二选一并评审 |
| `E_GENERATED_DRIFT` | 重跑生成物 ≠ 入库生成物 | 重跑 `--emit` 并提交 |
| `E_TYPE_UNMAPPED` | 类型表缺项 | 补 `type-map.json`（评审） |
| `E_PLAN_INCOMPLETE` | 生成类缺基类成员或 plan 缺成员 | 补 plan/基类 |
| `E_EXPORT_COLLISION` | `gn_proxy_*` 与既有导出同名 | 改名或复用既有导出 |
| `E_JDK_MISMATCH` | JDK 版本不符 | 锁定 JDK 或重生成清单 |
| `E_EXCEPTION_STALE` | 例外表条目无命中 | 删除条目（不得留孤儿） |

退出码：`0` 通过、`1` 漂移/违约、`2` 工具错误（输入缺失、IO）。

### 8.2 例外登记

`docs/programdb/proxy/exceptions.json`：

```json
{
  "format": "ghidra.proxy.exceptions/1",
  "entries": [
    {
      "id": "S1-EX-001",
      "target": "ghidra.program.database.mem.MemoryMapDB#getShorts(...)",
      "kind": "unsupported-construct",
      "reason": "默认端序语义尚未在内核暴露",
      "terminal": "Rust 内核（LS-1 C11）",
      "removal": "内核提供按端序的多字节读后删除本条并重生成",
      "owner": "LS-1",
      "expiresWith": "C11"
    }
  ]
}
```

规则：
- 每个例外必须有 `terminal`（终态归属）与 `removal`（可机械验证的解除条件），缺一 → `exit 2`。
- 例外只允许"未开通/不支持"，**不允许**"生成物可以带语义分支"。
- 例外与 C9 豁免表一样按符号级匹配；条目无命中即 stale，阻断。

### 8.3 与"显式失败"的关系

生成器的默认输出是 `UnsupportedOperationException`（`E_PROXY_UNWIRED` 文字常量），这满足 §4.6.4；当某个签名被 `wire` 后，失败点转移到内核错误码→Java 异常映射（`MemoryProxy`）。**任何情况下生成物都不得调用 Java 语义实现**。

---

## 9 与 C7 / C9 的衔接

| 阶段 | C7 | S-1 | C9 |
|---|---|---|---|
| 先后 | 先 | 中 | 后 |
| 依赖 | 无 | C7 完成后 `MemoryMapDB`/`MemoryBlockDB` 无 Java 语义，才能切 Mode B | S-1 完成后重生成棘轮基线，把 `generated` 文件移出基线 |
| 判据 | 默认原生、无 `getBytesJava` | `--check`/`--verify-classes` 绿、生成物零命中 | A 类归零 + 全壳棘轮 + CI required |
| 回滚 | revert C7 | 按类 revert + plan 回 `conform` | 删 workflow / 恢复上一版基线 |

关键衔接点：

1. **C7 之前不要切 Mode B**：否则生成壳会与残留 Java 语义共存，`conform` 校验会同时覆盖两套实现，读数失真。
2. **C9 基线必须等 S-1 一期完成后再生成**：否则生成文件会进基线，与 D9 的"零容忍"冲突。
3. **C8 的建块路径**：`MemoryMapDBAdapterV3` 在 C8 后仍是 `conform`；等 C11（建块行写下沉）再切 Mode B，避免生成壳继承一个仍在写表的基类。

---

## 10 S-1 自身验收判据

1. **清单**：`ls1-memory-v1.json` 覆盖 `ghidra.program.model.mem.**` 与 `ghidra.program.database.mem.**` 的全部 public 类/接口；条目数与 `--verify-classes` 统计一致；hash 入库。
2. **确定性**：同 JDK 下两次 `--emit` 到不同目录逐字节相同；换机器（同 JDK）相同；`--check` exit 0。
3. **漂移检出**：手工给一个 public 方法加参数 → `E_SIGNATURE_DRIFT`；手改生成文件一行 → `E_GENERATED_DRIFT`；两例都需红→绿日志。
4. **生成物质量**：生成 Java 文件薄壳门禁 `R1–R7=0`；生成类可编译、`conform` 类字节码 declared 面与清单相等。
5. **迁移闭环**：至少一个类（建议 `MemoryBlockDB`）完成 `conform → Mode B`，行为由既有 90 个 Java 测试四元组全 0 失败把守。
6. **Rust 侧**：`ghidra_native_proxy.h` 与生成符号一一对应；`check-header-exports.ps1` 两文件均 PASS；无 `E_EXPORT_COLLISION`。
7. **例外**：`exceptions.json` 每条有 `terminal`/`removal`，stale=0。
8. **CI**：`proxygen-gate` 在 PR 上真实运行并 required；与 C9 同时绿。

---

## 11 风险与未决

| 风险 | 说明 | 缓解 |
|---|---|---|
| Mode B 需要一次包内重构 | `MemoryMapDB`/`MemoryBlockDB` 的包内方法要搬进 Base，调用点会变 | 先只搬"状态+构造"，public 方法逐个转发，保持 `conform` 绿再切 |
| 生成类的继承层次 | `MemoryMapDB extends DomainObjectAdapterDB` 不能变；Base 必须插在两者之间 | `XxxBase extends DomainObjectAdapterDB`，生成 `Xxx extends XxxBase`；`--verify-classes` 比较 declared 面，不看继承 |
| 泛型/桥接方法 | javac 生成的 bridge 顺序可能受编译版本影响 | 清单记录 bridge/synthetic，生成器按规则重放；JDK 锁定 |
| 全量清单规模 | §9.1 实测约 24,800 条声明、9,846 条被脚本触达 | 一期只做 LS-1 内存域；二期按脚本触达频次分批（top200 → 1,065 → 全量），与 §5.5 同序 |
| Rust 生成物与手写 FFI 重叠 | 已有 306 导出 | 生成符号独立前缀 `gn_proxy_`，冲突即失败；不重复生成既有导出 |
| 反射绕过 | 包内可见的测试 hook 仍可被 `setAccessible` 调用 | C10 已登记残余；门禁禁止 `setAccessible` 出现在产品源码（R8 扩展） |

**需 owner 裁决（阻塞 S-1 开工）**：

1. 清单冻结基线取哪个提交（建议 S-1 开工提交，`s1-baseline`）。
2. 一期范围是否就是"`program.model.mem` + `program.database.mem`"（建议是）。
3. Mode B 的命名与可见性（建议 `XxxBase` 包内可见、生成 `Xxx` public）。
4. 生成 Rust 桩是否允许在 `#[no_mangle]` 层"转发既有导出"（建议允许，但必须一对一登记，不得复制实现）。

---

## 12 附录：最小可行切片（MVP）

按依赖顺序，S-1 一期可拆成四个可独立验收的提交：

| 提交 | 内容 | 验收 |
|---|---|---|
| S1-a | 清单工具 + `ls1-memory-v1.json` + `INDEX.md` | `--emit-manifest` 可复现；hash 稳定 |
| S1-b | 校验器 `--verify-classes` + 两个漂移红测 | 红→绿；CI job 骨架 |
| S1-c | 生成器 `--emit`/`--check`（先只生成 `unsupported` 体）+ Java 源集接入 | 重跑 diff 为空；生成文件可编译 |
| S1-d | 一个类迁 Mode B（`MemoryBlockDB`）+ wire 首批成员 + Rust 桩 | 既有测试全绿；C9 `generated` 零命中 |

MVP 完成后，S-1 的"生成式 proxy"从"没有"变成"可复跑、可回滚、可扩展"，后续按类逐个切换即可。

---

## 13 T3 边界与低成本预留（DA198）

### 13.1 结论

S-1 只服务 T1/T2，**本期不产出任何 T3 制品**。T3 解冻时的路线为"能力分层 + 中性 ABI IDL + 多语言后端"（DA198 方案 C），并明确**否决**"Java 签名直接生成 C ABI"（方案 A）。

| S-1 资产 | T3 复用判断 |
|---|---|
| 清单冻结/版本化、canonical JSON + SHA-256 | **直接复用**（换成 ABI 清单的来源） |
| 三模式生成器（`--emit/--check/--verify`） | **引擎复用**，模型与 backend 扩展 |
| 确定性纪律（排序/编码/两次互比/工具链锁定） | **直接复用** |
| CI 门禁形态（漂移即失败、例外 stale 即失败） | **直接复用**，校验器替换 |
| `conform → proxy` 迁移 | `conform` 复用；**Mode B 继承式分层不复用** |
| Java 字节码清单/生成物、受检异常映射、Java 句柄/epoch、回调白名单、薄壳门禁规则 | **不复用**（T1/T2 专属） |

### 13.2 三条 T3 边界（与 DA198 同文）

1. **T3 公共 ABI 不镜像 Java API**：不以 `ghidra.program.model` / `ghidra.program.database` 的类/接口形状定义 C ABI；T3 的 API 以能力（打开、只读快照、写事务、查询与分析、绑定）为单位，句柄与错误码自带所有权/生命周期语义。
2. **T3 验收不继承脚本兼容判据**：不要求 `GhidraScript` 零改代码，不要求字段注入、反射可见性或受检异常控制流；判据＝无 JVM 打开原生库、能力层读写与查询、跨语言绑定可用、O1/O5 与语义契约一致。
3. **T3 与 T2 内部 ABI 分版本、分头文件**：T2 的 Rust↔JVM 桥 ABI 可随 T2 演进；T3 公共 ABI 冻结后按 `abi_version` 协商演进。两者不得共用头文件、版本号或符号命名空间。

### 13.3 三处低成本预留

#### 13.3.1 中性 `CallableEntity` 模型

- 共享层实体（不含任何 JVM 概念）：`{ id, kind, name, params[], returns, errorContract, ownership, threadAffinity, sourceKind }`；`id = sha256(sourceKind | fqn | name | descriptor)[0..16]`，清单、生成物与门禁共用同一 `id`。
- Java 专有字段收进可选 `java` 子对象：`descriptor`、`signature`、`throws`、`public/protected`、`bridge/synthetic`、`default`。
- 清单 `source.kind ∈ { java-bytecode, abi-c-header, abi-idl }`；新增字段在 `format: /1` 内**可选、缺省不序列化**，保证现有 Java 清单字节不变。
- 硬规则：共享层与 backend 不得出现 JVM 词（descriptor/throws/class/interface）；该边界由 `grep` 门禁复核，命中只在 `java{}` 子对象与 `Java*` 实现内。

#### 13.3.2 Backend SPI

- `ProxyGen` 只负责 model 构建与调度；输出由 `Backend` 实现。一期：`JavaBackend`、`RustBackend`；预留：`CHeaderBackend`、`PythonBackend`（C++/C# 同族）。
- `proxy-plan.json` 增加可选 `backends: ["java","rust"]`；缺省即一期两后端。请求未实现的后端必须 `E_BACKEND_UNAVAILABLE` 并非零退出，**不得静默跳过**。
- backend 只能消费 `CallableEntity`，不得读取字节码或 `java{}` 子对象；由接口签名与评审双重约束。

#### 13.3.3 Verifier 参数化

- `Verifier` SPI：一期 `JavaBytecodeVerifier`（`java.lang.classfile`，declared 面 vs 清单）；预留 `AbiVerifier`（`nm -D`/`dumpbin` 导出符号 vs 清单；`offsetof`/`static_assert` 结构布局与大小 vs 清单）。
- CLI 统一 `--verify --source-kind java-bytecode|abi`；CI job 按 source-kind 选择 verifier，不把 JVM 假设写进脚本。
- 失败码分离：`E_SIGNATURE_DRIFT`（Java）、`E_ABI_DRIFT`（T3）；报告字段与比较逻辑共用。
- 一期只实现 `JavaBytecodeVerifier`；`AbiVerifier` 只留接口与 `E_NOT_IMPLEMENTED` 桩，**不新增 T3 头文件、绑定或 CI job**。

### 13.4 明确不预留、不迁移

Mode B 继承式分层、受检异常映射表、Java 句柄/epoch 设计、四类回调白名单、C9 薄壳门禁规则集：均为 T1/T2 专属。把它们带进 T3 会把 Java 对象模型（迭代器、集合、GC 身份、受检异常）冻进 C ABI，直接违反 §13.2 第 1、2 条。

### 13.5 验收

1. S-1 一期不出现 T3 制品：无 `abi/` IDL、无 `CHeaderBackend` 生成物、无 T3 CI job；既有 `ghidra_native_proxy.h` 属 T1/T2，不计入 T3 制品。
2. `--source-kind` 存在且默认 `java-bytecode`；选择 `abi` 时 `AbiVerifier` 返回 `E_NOT_IMPLEMENTED` 并非零退出（显式失败，不静默）。
3. 预留落地后 `ls1-memory-v1.json` **逐字节不变**（新字段缺省不序列化），且 `--check` 仍为空 diff。
4. `grep` 复核：JVM 词只出现在 `java{}` 子对象与 `JavaBackend`/`JavaBytecodeVerifier` 内；共享模型与 backend 无 JVM 依赖。

# `l2/code` 合入 master 并复跑 shell32 基线 — Implementation Plan

> 背景：用户 2026-12-09 批准「并行开发前提」的三个动作，本计划只做**动作 1**。
> 动作 1 原文：**`l2/code` 先合 master**，把 DA85–DA88 与 shell32 基线拿进来，然后在
> `l2/code` 上复跑 shell32 基线，确认 M1 在第二语料仍等价。
>
> 依据：`docs/programdb/design/l2-slice-code-design.md`（LS-2 片设计）、
> `docs/superpowers/plans/2026-12-08-l2-parallel-readiness.md`（跨树冲突点 5 条）、
> `docs/programdb/decision-log.md` DA85–DA88。

## 状态（开工前实测，2026-12-09 00:40 JST）

| 项 | 值 |
|---|---|
| worktree | `D:\prog\github\ghidra-l2code` |
| 分支 | `l2/code`，tip `66ccd902c1`，工作区干净 |
| master tip | `f8d496bb73` |
| 关系 | `l2/code` 领先 22 提交、落后 master 34 提交；`master` **不是** `l2/code` 的祖先 |
| 试合并结果 | `git merge --no-commit --no-ff master` → **只有 1 个冲突文件** `docs/programdb/decision-log.md`；`native/ghidra-native/src/db/mod.rs` 自动合并干净（23 个 `pub mod`，同时含 `native_reader` 与 `address_map`/`code`）；头文件、`Table.java`、`NativeTableStorage.java` 无冲突标记 |
| 分支自身构建产物 | `Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll` 存在；`native\ghidra-native\build\rust-target\release\dbdump.exe` **不存在**（master 的 `Cargo.toml` 新增了 `[[bin]] dbdump`，合入后才有该 bin 目标） |
| 工具链 | `cargo 1.100.0`（`C:\Users\qiang\.cargo\bin\cargo.exe`）；git bash 在 `C:\Program Files\Git\bin\bash.exe`（无 `bash` 在 PATH） |

## Global Constraints

1. **DA 编号只在 master 上分配**（`docs/superpowers/plans/2026-12-08-l2-parallel-readiness.md:401-403`）。
   本分支占用的 `DA77`/`DA78`/`DA79` 与 master 的同号条目是**不同三条**，必须在合入前改号。
2. **`STAGE-INDEX.md` 的状态列只在 master 上改**（同上 `:405-407`）。本分支只写证据目录路径，不改状态单元格。
3. **头文件 ABI 追加区按小节名解冲突，不重排既有小节**（同上 `:408-410`）。实测两侧不冲突（master 自 merge-base 起未改 `ghidra_native_db.h`），本计划不得引入重排。
4. **`Table.java` / `NativeTableStorage.java` 两片共用**：实测 master 自 merge-base `3f59f73d11` 起未改这两个文件，本计划不得改动它们。
5. **产物不共享**：两棵树各自构建，证据脚本里不得出现指向另一棵树的绝对路径（`run-l2-baseline-pair.ps1` 的 `$Repo` 默认值是 `D:\prog\github\ghidra`，在 `l2/code` 上跑必须显式传 `-Repo`）。
6. **测试结论一律以 JUnit XML 聚合为准**，不以 Gradle 退出码为准：`gradle/javaTestProject.gradle:160` 的 `ignoreFailures = true` 会让 `:DB:test` 永远 exit 0（见 `docs/programdb/design/l2-slice-memory-design.md` §11.10 债务 1）。
7. **不得改 `.gbf` 磁盘布局**；不得删除任何 Java 实现（回退靠开关）。
8. **假阳性禁区**：`Ghidra/Features/Base/data/typeinfo/win32/msvcrt/iids.txt`（10 处）与 `docs/disassembly/impl/cpp-dll/out/disasm.txt`（60 处）里的 `DA77`/`DA78`/`DA79` 是 GUID 片段与反汇编地址，**任何改号操作都不得触碰这两个文件**。

## Review Focus

- 改号是否**只**落在 8 个真引用文件上，两个假阳性文件字节不变。
- 合并后 `decision-log.md` 是否**同时**保留 master 的 DA77–DA88 与分支的 DA89–DA91，且**没有两份同号条目**。
- 复跑基线是否**真在 `l2/code` 树上**跑（不是引用 master 的旧证据），且两腿 `count`/`keyfnv`/`bodyfnv` 逐表相同。
- 复跑时必须证明 ON 腿**真的走了 native**（`serve=native`），不能出现「ON 腿退回 Java 也算 SAME」的假绿。

## 1. 任务总览

| Task | 内容 | 依赖 |
|---|---|---|
| 1 | 分支内 DA 改号：`DA77`/`DA78`/`DA79` → `DA89`/`DA90`/`DA91`（8 个文件） | 无 |
| 2 | 合入 master，解 `decision-log.md` 冲突 | Task 1 |
| 3 | 构建 + Rust 测试 + Java 测试 + `verify-code-m1.ps1` | Task 2 |
| 4 | 在 `l2/code` 上复跑 `shell32.dll` 的 `-noanalysis` 基线 | Task 3 |
| 5 | 文档收口：DA 记录、证据目录、跨树编号登记 | Task 4 |

## 2. 改号映射（Task 1 的权威值）

| 旧 | 新 | 标题（改号后仍用原标题文字） |
|---|---|---|
| `DA77` | **`DA89`** | L2 ABI 扩展裁决：错误码 A 方案、新域 family tag、符号清单前置与共享 FFM 基座（2026-12-07） |
| `DA78` | **`DA90`** | 三个工厂文件：本机与本仓全部分支均无，待提供路径（2026-12-07） |
| `DA79` | **`DA91`** | `Table.rebuild()` 的 maxKey 比较方向：只登记不修（2026-12-07） |

选择 89–91 的理由：master 现有最大号为 **DA88**（`Data.Type ID` 随引擎变化），89 起连续三号空闲；`l2/mem` 的 `decision-log.md` 现有最大号也是 DA88，故两片不会撞。

### 2.1 必须改的 8 个文件与命中数（`git grep -c -E 'DA7[789]' HEAD` 实测）

| 文件 | 命中数 | 说明 |
|---|---|---|
| `docs/programdb/decision-log.md` | 7 | 三条目正文（`## DA77 —`、`## DA78 —`、`## DA79 —`）+ 文内引用 |
| `docs/programdb/design/l2-native-abi-inventory.md` | 7 | §12 裁决表 |
| `docs/programdb/design/uc-c1-address-map-implementation.md` | 8 | §5 ABI 对齐 |
| `docs/programdb/evidence/l2-code/20261207-m1-closeout/RESULT.md` | 4 | 收尾报告 |
| `docs/programdb/plans/2026-12-07-ls2-code-m1.md` | 2 | M1 计划 |
| `native/ghidra-native/include/ghidra_native_db.h` | 1 | 第 967 行注释 `DA77: family 0x01` |
| `native/ghidra-native/src/db/ffi_address_map.rs` | 4 | 模块注释与 family 注释 |
| `native/ghidra-native/src/db/ffi_code.rs` | 1 | 模块注释 |

### 2.2 不得触碰的 2 个文件（假阳性）

| 文件 | 命中数 | 真身 |
|---|---|---|
| `Ghidra/Features/Base/data/typeinfo/win32/msvcrt/iids.txt` | 10 | GUID 片段（如 `269E03F2-DA79-4787-…`） |
| `docs/disassembly/impl/cpp-dll/out/disasm.txt` | 60 | 反汇编地址（如 `000000018000DA78:`） |

---

## Task 1: 分支内 DA 改号（`DA77`/`DA78`/`DA79` → `DA89`/`DA90`/`DA91`）

**目标**：在合入 master **之前**，把本分支占用的三个 DA 号改到空闲段，使合并后不存在两份同号条目。

**文件**：见 §2.1 的 8 个文件。**严禁**改动 §2.2 的两个文件。

**步骤**

1. 先记录基线，确认假阳性文件不会被动到：

   ```powershell
   cd 'D:\prog\github\ghidra-l2code'
   git grep -c -E 'DA7[789]' HEAD
   ```

   预期输出恰好是 §2.1 + §2.2 的 10 行，计数与表中一致。

2. 对 8 个真引用文件做**整词**替换。用词边界 `\b`，避免 `DA770` 之类被误伤：

   ```powershell
   $files = @(
     'docs/programdb/decision-log.md',
     'docs/programdb/design/l2-native-abi-inventory.md',
     'docs/programdb/design/uc-c1-address-map-implementation.md',
     'docs/programdb/evidence/l2-code/20261207-m1-closeout/RESULT.md',
     'docs/programdb/plans/2026-12-07-ls2-code-m1.md',
     'native/ghidra-native/include/ghidra_native_db.h',
     'native/ghidra-native/src/db/ffi_address_map.rs',
     'native/ghidra-native/src/db/ffi_code.rs'
   )
   foreach ($f in $files) {
     $t = [IO.File]::ReadAllText($f)
     $t = [regex]::Replace($t, '\bDA79\b', 'DA91')
     $t = [regex]::Replace($t, '\bDA78\b', 'DA90')
     $t = [regex]::Replace($t, '\bDA77\b', 'DA89')
     [IO.File]::WriteAllText($f, $t, (New-Object Text.UTF8Encoding($false)))
   }
   ```

   **替换顺序必须是 79→78→77 的降序**（本步已如此）。若先替换 `DA77`，`DA77` 里不含 `DA78`/`DA79`，顺序其实无关；降序只是为了让 diff 更易读。

3. 在 `docs/programdb/decision-log.md` 的 `## DA89 —` 条目正文开头，把历史沿革说明改写为**两跳**，并说明第二跳原因。原文（改号后）是：

   > **编号与合并裁定（本次 `l2/code` 合并 master）**：本决策原登记为 `DA68`；master 已占用 DA68–DA76（DA68 = LS-1 M2 开工，DA75/DA76 以 `###` 小节记于文末），故改号为 **DA89**，正文、设计稿、计划、清点文档与代码注释同步更新。本次合并另有三条裁定：
   > …
   > 3. **DA 编号**：原 `DA68` 改为 `DA89`，设计稿、计划、清点文档与代码注释中的引用同步。

   改写为：

   > **编号沿革**：本决策原登记为 `DA68`；第一次合并时 master 已占用 DA68–DA76，故改为 `DA77`。
   > 第二次合并（2026-12-09，`l2/code` 合 master）时发现 master 的 `DA77`/`DA78`/`DA79` 是**另外三条**
   > 不同决策（记录级差分 / M3 第 3 项 / M3 第 4 项），按「DA 编号只在 master 上分配」的规则，
   > 本分支三条改号为 **`DA89`/`DA90`/`DA91`**（master 当时最大号 DA88）。
   > 正文、设计稿、计划、清点文档与代码注释已同步。
   >
   > **编号与合并裁定（本次 `l2/code` 合并 master）**：本次合并另有三条裁定：
   > …
   > 3. **DA 编号**：本分支三条为 `DA89`/`DA90`/`DA91`，master 的 `DA77`–`DA88` 保持不变。

   （保留原有三条裁定的 1、2、4…项文字，只改编号相关部分。）

4. 自检：确认改号后 8 个文件里 `DA7[789]` 命中数为 0，且两个假阳性文件计数不变。

   ```powershell
   git grep -c -E 'DA7[789]' -- $files   # 期望：无输出（退出码 1）
   git diff --stat                        # 期望：恰好 8 个文件被改
   git diff --numstat -- Ghidra/Features/Base/data/typeinfo/win32/msvcrt/iids.txt docs/disassembly/impl/cpp-dll/out/disasm.txt
   # 期望：无输出
   ```

5. 提交：

   ```
   docs(code): renumber branch DA77/78/79 to DA89/90/91 before merging master
   ```

**验收**

- `git grep -c -E 'DA7[789]'` 在 8 个真引用文件上返回空；在两个假阳性文件上计数仍为 10 与 60。
- `docs/programdb/decision-log.md` 内三条目的标题仍保留原标题文字，只换号。
- 新增的「编号沿革」段落同时提到 `DA68`、`DA77`、`DA89` 三个号，读者能追到历史。
- 提交信息里出现 `DA89`/`DA90`/`DA91` 与 `master`。

---

## Task 2: 合入 master 并解 `decision-log.md` 冲突

**目标**：把 master 的 DA85–DA88、`run-l2-baseline-pair.ps1`、shell32 基线证据、`dbdump` bin 目标带进 `l2/code`，且不留同号条目。

**前置**：Task 1 已提交。

**步骤**

1. 记录 BASE 并确认干净：

   ```powershell
   cd 'D:\prog\github\ghidra-l2code'
   git rev-parse HEAD      # 记下这个值作为 Task 2 的 BASE
   git status --porcelain  # 必须为空
   git fetch . master       # 同仓，无需网络
   ```

2. 合并（**必须 `--no-ff`**，保留可回溯的合并点）：

   ```powershell
   git merge --no-commit --no-ff master
   ```

   预期：只有 `docs/programdb/decision-log.md` 报 `CONFLICT (content)`。若出现**任何第二个**冲突文件，**停车**并报告（说明 Task 1 或对 master 的假设不成立）。

3. 解 `decision-log.md` 冲突。冲突形态是「两侧都在同一锚点后追加」，因此解法是**顺序拼接**：

   - 取 **master 侧**整段（`### DA77 记录级差分通过…` 起到 `## DA88 …` 条目结束）放**前**；
   - 取 **本分支侧**整段（`## DA89 — L2 ABI 扩展裁决…` 起到 `## DA91 — Table.rebuild() …` 条目结束）放**后**；
   - 删除全部 `<<<<<<<` / `=======` / `>>>>>>>` 行。

   拼接后自检（必须逐条通过）：

   ```powershell
   # a) 同号条目必须唯一：每个 DA 号只出现一次标题
   Select-String -Path 'docs\programdb\decision-log.md' -Pattern '^#{2,3} DA(\d+)' |
     ForEach-Object { $_.Matches[0].Groups[1].Value } | Group-Object | Where-Object Count -gt 1
   # 期望：无输出

   # b) 两侧条目都在
   Select-String -Path 'docs\programdb\decision-log.md' -Pattern '^#{2,3} DA(77|78|79|85|86|87|88|89|90|91)\b'
   # 期望：10 行，且 DA77/78/79 是 master 的标题文字，DA89/90/91 是本分支的标题文字

   # c) 冲突标记清零
   Select-String -Path 'docs\programdb\decision-log.md' -Pattern '^(<<<<<<<|=======|>>>>>>>)'
   # 期望：无输出
   ```

   **特别注意**：master 的 `### DA77` 是三级标题（`###`），本分支的 `## DA89` 是二级标题（`##`）。**不要**为了统一层级去改任何一侧的标题级别——那会让 `Group-Object` 之外的 grep 断掉，且改动不在本任务范围内。

4. 复核 master 带入的关键文件确实到位：

   ```powershell
   Test-Path 'docs\programdb\tools\run-l2-baseline-pair.ps1'                 # True
   Test-Path 'native\ghidra-native\src\dbdump.rs'                            # True
   Select-String -Path 'native\ghidra-native\Cargo.toml' -Pattern 'name = "dbdump"'   # 1 行
   Select-String -Path 'Ghidra\Features\Base\src\main\java\ghidra\app\util\bin\format\pe\DelayImportDataDirectory.java' -Pattern 'getAddressOfData'
   # 期望：DA88 的排序修复存在（至少 1 行）
   Test-Path 'docs\programdb\evidence\l2-baseline\20261208-2308-shell32-fixrep\summary.txt'   # True
   ```

5. 复核 `mod.rs` 自动合并后两侧模块都在（23 个 `pub mod`）：

   ```powershell
   (Select-String -Path 'native\ghidra-native\src\db\mod.rs' -Pattern '^\s*pub mod ').Count
   # 期望：23
   Select-String -Path 'native\ghidra-native\src\db\mod.rs' -Pattern 'pub mod (native_reader|address_map|code);'
   # 期望：3 行
   ```

6. 提交合并：

   ```
   Merge master into l2/code: take DA85-DA88, shell32 baseline evidence, dbdump bin
   ```

**验收**

- `git log --oneline -1` 显示一个 merge commit，其两个父提交分别是 Task 1 的 HEAD 与 `f8d496bb73`。
- 上面第 3 步 a/b/c 三条自检全通过。
- 第 4、5 步所有 `Test-Path` / 计数断言通过。

---

## Task 3: 构建与测试门禁

**目标**：证明合入后 `l2/code` 仍能构建、Rust 侧测试全绿、Java 侧 code/addr_map 测试全绿、M1 结构性检查通过。

**前置**：Task 2 已提交。

**步骤**

1. 构建 DLL 与 jar（`cargoBuild` 由 `:DB:processResources` 触发，会顺带产出 `dbdump`）：

   ```powershell
   cd 'D:\prog\github\ghidra-l2code'
   cmd.exe /d /c "gradlew.bat :DB:jar :SoftwareModeling:jar --offline --no-daemon > build\task3-build.txt 2>&1"
   $LASTEXITCODE   # 期望 0
   ```

   **注意**：必须用 `cmd.exe /d /c` 且重定向到文件，不能直接在 pwsh 管道里捕获——常驻 daemon 会继承 stdout 句柄，被捕获的管道等不到 EOF（`run-l2-baseline-pair.ps1:47-49` 已记此坑）。

2. 确认两个产物存在：

   ```powershell
   Test-Path 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'          # True
   Test-Path 'native\ghidra-native\build\rust-target\release\dbdump.exe'          # True（合入 master 后新增）
   ```

   若 `dbdump.exe` 缺失，单独构建：

   ```powershell
   $env:CARGO_TARGET_DIR = (Resolve-Path 'native\ghidra-native\build\rust-target').Path
   cargo build --release --bin dbdump --manifest-path 'native\ghidra-native\Cargo.toml'
   ```

3. Rust 测试（含 `abi_declarations.rs` 的双向一致性）：

   ```powershell
   $env:CARGO_TARGET_DIR = (Resolve-Path 'native\ghidra-native\build\rust-target').Path
   cargo test --release --manifest-path 'native\ghidra-native\Cargo.toml' *> 'build\task3-cargo-test.txt'
   $LASTEXITCODE   # 期望 0
   Select-String -Path 'build\task3-cargo-test.txt' -Pattern 'test result:' | ForEach-Object { $_.Line }
   ```

   **关键**：`native/ghidra-native/tests/abi_declarations.rs` 只在 `gn_code_` 命名空间内比对导出与声明。合并后必须仍绿——若它变红，说明 `mod.rs` 的自动合并丢了某个 `code` 导出，**停车**。

4. Java 测试（用 `native-code.init.gradle`，它会把四个开关置 true 并要求 native 必须可用）：

   ```powershell
   cmd.exe /d /c "gradlew.bat --offline --configure-on-demand -I docs\programdb\tools\native-code.init.gradle :DB:test --tests db.NativeCodeViewTest --tests db.TableProjectionHandleTest --tests db.NativeAddressMapTest > build\task3-dbtest.txt 2>&1"
   cmd.exe /d /c "gradlew.bat --offline --configure-on-demand -I docs\programdb\tools\native-code.init.gradle :Base:test --tests ghidra.program.database.code.CodeProjectionEquivalenceTest --tests ghidra.program.database.code.CodeProjectionRowEquivalenceTest --tests ghidra.program.database.map.AddressMapNativeDifferentialTest > build\task3-basetest.txt 2>&1"
   ```

   **不要**用 `$LASTEXITCODE` 判定成败。必须聚合 JUnit XML：

   ```powershell
   $xml = Get-ChildItem -Path 'Ghidra\Framework\DB\build\test-results','Ghidra\Features\Base\build\test-results' -Recurse -Filter '*.xml' |
     Where-Object { $_.Name -match 'NativeCodeView|TableProjectionHandle|NativeAddressMap|CodeProjection|AddressMapNative' }
   $tot=0;$fail=0;$err=0
   foreach ($f in $xml) {
     [xml]$d = Get-Content -LiteralPath $f.FullName
     $tot  += [int]$d.testsuite.tests
     $fail += [int]$d.testsuite.failures
     $err  += [int]$d.testsuite.errors
   }
   "tests=$tot failures=$fail errors=$err"
   ```

   **验收条件**：`$tot -ge 1`（不能是 0 个用例——0 个用例意味着 `--tests` 过滤器没匹配上，是假绿）且 `$fail -eq 0` 且 `$err -eq 0`。

5. 跑 M1 结构性检查：

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File 'docs\programdb\tools\verify-code-m1.ps1' -Repo 'D:\prog\github\ghidra-l2code'
   ```

   预期 6 行 `PASS` + `RESULT PASS`。

   **注意**：第 ④ 项 `abi-append-only` 用 `git diff --unified=0 master HEAD -- ghidra_native_db.h` 判「不得有 `^-GN_API`」。合并后 `HEAD` 已含 master，该 diff 只剩 code 的追加，语义仍成立——但**若它变红**，先看是不是合并引入了行移动，**不要**直接改脚本放行。

**验收**

- 构建退出码 0，两个产物存在。
- `cargo test` 退出码 0，且输出里至少有一条 `test result: ok`。
- JUnit 聚合 `tests >= 1 && failures == 0 && errors == 0`，并把该行贴进报告。
- `verify-code-m1.ps1` 输出 `RESULT PASS`。

---

## Task 4: 在 `l2/code` 上复跑 `shell32.dll` 基线

**目标**：证明「合入 master 后，本分支的 M1 在第二语料（8,189,472 B 的 `shell32.dll`）上仍与 Java 引擎逐表等价」，并且证据**落在 `l2/code` 树内**。

**前置**：Task 3 已通过。

**步骤**

1. 确认 master 树当前空闲（脚本会 overlay jar/dll 到 master 树）：

   ```powershell
   Get-CimInstance Win32_Process -Filter "Name='java.exe'" |
     Where-Object { $_.CommandLine -and $_.CommandLine -match 'ghidra\\Ghidra\\RuntimeScripts|D:\\prog\\github\\ghidra\\Ghidra' -and $_.CommandLine -notmatch 'ghidra-l2code' } |
     Select-Object ProcessId, CommandLine
   ```

   预期：空。非空则等它结束（不要强杀）。

2. 用**显式 `-Repo`** 跑（默认值指向 master 树，会跑错树）：

   ```powershell
   cd 'D:\prog\github\ghidra-l2code'
   powershell -NoProfile -ExecutionPolicy Bypass -File 'docs\programdb\tools\run-l2-baseline-pair.ps1' `
     -Corpus 'C:\Windows\System32\shell32.dll' `
     -Repo 'D:\prog\github\ghidra-l2code' `
     -Evidence 'D:\prog\github\ghidra-l2code\docs\programdb\evidence\l2-baseline\20261209-l2code-shell32' `
     -SkipBuild
   ```

   `-SkipBuild` 是对的：Task 3 已构建过同一份源码。若 Task 3 之后又改过代码，**去掉 `-SkipBuild`**。

3. 读 `summary.txt`，逐表核对：

   ```powershell
   Get-Content 'docs\programdb\evidence\l2-baseline\20261209-l2code-shell32\summary.txt'
   ```

   **必须全部满足**：

   | 表 | 期望 |
   |---|---|
   | `Data` | `count=79949`，两腿 `keyfnv` 与 `bodyfnv` 相同 |
   | `Comments` | `count=8517`，两腿相同 |
   | `Symbols` | `count=35953`，两腿相同 |
   | `Function Data` | `count=31594`，两腿相同 |
   | `Instructions` / `Prototypes` | `count=0`（`-noanalysis` 下为空是正常的），两腿相同 |
   | 末行 | `verdict=PASS` |

   `Data` 的 `bodyfnv` 应为 **`8e706a16b61e88db`**（DA88 修复后的值，见 master 的 `20261208-2308-shell32-fixrep/summary.txt`）。若不同，说明 DA88 的排序修复没带进来或没生效——**停车**，不要继续。

4. 排除假绿：证明 ON 腿真的走了 native。

   ```powershell
   Select-String -Path 'docs\programdb\evidence\l2-baseline\20261209-l2code-shell32\import-native.txt' -Pattern 'fallback|Fallback|served=|nativeTable'
   ```

   并确认两腿日志里没有整段退回 Java 的迹象。若 `import-native.txt` 里出现大量 fallback 告警，**停车**。

**验收**

- `summary.txt` 六表全 `SAME`、`mismatches=0`、`verdict=PASS`。
- `Data` 的 `bodyfnv` 为 `8e706a16b61e88db`。
- 证据目录在 `l2/code` 树内（`git status` 能看到，属可提交内容）。

---

## Task 5: 文档收口

**目标**：把本轮的合并、改号、复跑结果写进决策日志与状态索引，且不越权改 master 的状态列。

**前置**：Task 4 已通过。

**步骤**

1. 在 `docs/programdb/decision-log.md` **本分支侧末尾**（`## DA91` 条目之后）追加一条新决策，号用 **`DA92`**（89–91 已被 Task 1 占用，master 最大 88）：

   ```
   ## DA92 `l2/code` 合入 master、分支 DA 改号与 shell32 基线复跑（2026-12-09）
   ```

   正文必须含四节：

   - **一、改号**：`DA77`/`DA78`/`DA79` → `DA89`/`DA90`/`DA91`，理由（master 同号是另外三条 + 「DA 编号只在 master 上分配」），影响面 8 个文件，两个假阳性文件未动。
   - **二、合并**：merge commit 的 hash、带入的 master 内容（DA85–DA88、`run-l2-baseline-pair.ps1`、shell32 证据、`dbdump` bin、DA88 的 `DelayImportDataDirectory` 排序修复）、冲突只有 `decision-log.md` 一个文件及解法。
   - **三、复跑结果**：Task 4 的六表数字 + `Data bodyfnv=8e706a16b61e88db` + 证据目录路径。
   - **四、对 DA87 的追认与修正**：见下条。

2. **对 DA87 的裁定（用户已授权「DA87 我没看过，你自己定」）**：

   DA87 是 agent 自授权的 `LS-2` 立项复核（六条逐条打勾）。裁定为**结论认可、两处证据须修正**：

   | 项 | DA87 原文 | 本裁定 |
   |---|---|---|
   | ⑤ 大语料判据可用 | 「✔（带 DA86 修正）」，证据是 master 上跑通 npp + shell32 | **保留 ✔，但证据来源改写**：DA88 已修根因，`Data` 两腿 bodyfnv 现已相同；判据仍按 DA86 的**名字级**比较（更稳），但「必须解释清才能开 L2」的前置已由 DA88 结清。证据补 `l2/code` 复跑（Task 4 的目录） |
   | ① 存储侧先就位 | 引用 `LS-1`/`LS-3` 关账 | **保留 ✔**，但注明：`UC-C1`（`addr_map`）在本分支合 master 前**只存在于 `l2/code`**；`l2/mem` 树里的「前置①✔」是引用声明、不是事实，需 `l2/mem` 合 master 后才兑现 |

   并在 `docs/programdb/STAGE-INDEX.md` 里**只**追加一行证据指针（不改任何状态单元格，遵守 Global Constraint 2）：

   > `l2/code` 已于 2026-12-09 合入 master（DA92），分支 DA 改号为 89–91，shell32 基线在本树复跑通过（证据 `evidence/l2-baseline/20261209-l2code-shell32/`）。

   若 `STAGE-INDEX.md` 在本分支上不存在该文件或不允许改，则**跳过**并在 DA92 里记「状态列留待 master 侧更新」。

3. 登记跨树编号占用，供 `l2/mem` 与 master 后续使用。写进 DA92 的「一、改号」末尾：

   > **编号占用登记**：`DA89`–`DA91` 由 `l2/code` 占用（合入 master 后生效）；`DA92` 为本条。
   > `l2/mem` 与后续分支请从 **`DA93`** 起。

4. 提交：

   ```
   docs(code): record the master merge, DA renumbering and the shell32 rerun (DA92)
   ```

**验收**

- `decision-log.md` 里 `DA92` 条目四节齐备，且 §一 的编号占用登记写明「从 DA93 起」。
- `STAGE-INDEX.md` 的状态单元格字节未变（用 `git diff` 证明只新增了一行）。
- 提交信息含 `DA92`。

---

## 3. 停车条件

遇到以下任一情况，**停止并报告**，不要自行绕过：

1. Task 2 的合并出现**第二个**冲突文件。
2. Task 3 的 `cargo test` 或 JUnit 聚合出现任何 failure/error。
3. Task 3 的 `verify-code-m1.ps1` 第 ④ 项 `abi-append-only` 变红。
4. Task 4 的 `Data` 表 `bodyfnv` 不是 `8e706a16b61e88db`。
5. Task 4 的两腿出现任何一张表 `SAME` 之外的判定。
6. Task 4 的 ON 腿日志显示整段退回 Java（假绿）。
7. 任何操作需要改动 `Table.java` / `NativeTableStorage.java` / `ghidra_native_db.h` 的既有小节顺序。

## 4. 本计划明确不做的事

- 不把 `l2/code` 合回 master（那是动作 2 之后的事）。
- 不改 `STAGE-INDEX.md` 的任何状态单元格（Global Constraint 2）。
- 不动 `l2/mem` 树、不定义「n≥8 容忍口径」（那是动作 3）。
- 不做 `LS-2` 的 M2 实现（本计划只到「合入 + 复跑通过」）。
- 不改 `Table.rebuild()` 的 maxKey 方向（DA91 已裁定只登记不修）。

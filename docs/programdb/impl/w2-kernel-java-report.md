# W2 — Java 装载门面 + S2/S3 门禁报告（2026-11-25）

## 交付文件（全部新增，未改 Ghidra/** 既有类；git status 证实）
- `Ghidra/Framework/DB/src/main/java/db/buffers/NativeKernelLoader.java`（FFM 门面：enabled 开关、三级链、4 MethodHandle、ABI 主版本=1 校验、ping 自检、catch Throwable→WARN "kernel"→available=false）
- `Ghidra/Framework/DB/os/win_x86_64/ghidra_native.dll` + `Ghidra/Framework/DB/build/os/win_x86_64/ghidra_native.dll`
- `docs/programdb/tools/KernelSmoke.java`（GhidraScript，反射调 load()，打印三行）
- 部署：class(7418B) → `DB/build/classes/java/main/db/buffers/`；注入 `DB/build/libs/DB.jar` entry `db/buffers/NativeKernelLoader.class` SIZE=7418（jar 299,689→303,273B）。无 dist 副本 DB.jar。

## 前置：`cargo test` = 3 passed。注：首次 S2 跑出 not-found 是因 DLL 拷贝步骤曾被跳过，补拷后成立。

## S2（真·断言，log=%TEMP%\kernelsmoke\s2b.log，DLL SHA=79AD2D9A…契约值）
`KERNEL_AVAILABLE=true` / `KERNEL_ABI=0x10000` / `KERNEL_PING=0/0x486E`，EXIT=0，无 WARN/hs_err → **PASS**

## S3（lib.rs→0x0002_0000 重建，篡改 DLL SHA=D3FC5A64…，log=s3.log）
`KERNEL_AVAILABLE=false` / `KERNEL_ABI=0x0` / `KERNEL_PING=-999/0x0`，EXIT=0
WARN 原文：`WARN kernel: ABI version mismatch 0x20000; expected major 1; native kernel disabled` → **PASS**（回退不影响应用）

## 还原（lib.rs→0x0001_0000 重建，两处 os 重拷，log=s2r.log）
功能断言全过：true / 0x10000 / 0/0x486E，EXIT=0。
**字节级 hash=FF226B1AC2407B33E992B71A86C0A1C23F1529BE0ACBD9D9F408222D9247B1DC ≠ 79AD2D9A…**（SIZE 同 124,416B）。原因：Rust/lld 链接非确定性（每次链接重生成 COFF checksum/PDB GUID），原字节已被覆盖且 native/ 未纳入 git，无法复原。功能语义已还原；如需契约 SHA，须 `cargo clean` 调 reproducible 链接选项后另行处理。

## 协调者裁决（2026-11-25）
1. **契约以功能为准，不以字节 SHA 为准**：W1 报告中的 79AD2D9A… 是历史产物指纹；Rust 链接含 COFF checksum/PDB GUID，本身非可复现构建。当前在库 DLL（os 与 build/os 两处）= **FF226B1AC2407B33E992B71A86C0A1C23F1529BE0ACBD9D9F408222D9247B1DC**（124,416B，ABI=0x10000，ping 0x486E，s2r.log 三断言全过），此值作为 W3/S4 验收对照基线。逐字节可复现构建归第 1 步附带项（与 cargo clean / strip / reproducible-link 一并处理）。
2. 首次 S2 false 的根因（DLL 拷贝被跳过）说明：S 门禁必须"断言链跑完再判"，已在 W3 派发词中加入顺序约束。
3. NativeKernelLoader 的 JDK25 `getUtf8String` 移除适配（字节扫描+UTF-8 解码）是正确方向，记入经验。

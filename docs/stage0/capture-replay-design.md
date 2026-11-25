# 阶段0：录制代理 + 回放夹具设计

> 目标：在不改动 Ghidra 生产代码（Java / C++）的前提下，用"外部同名替换 + 录制的输入输出夹具"支撑去编译能力的回归测试。本文给出代理方案、录制 SOP、夹具格式、golden 目录/manifest 与风险表。

## 1. 代理方案（推荐：同名替换 + 真 exe 改名）

### 1.1 结论

推荐**零侵入替换**：把真正的 `decompile.exe` 改名为 `decompile_real.exe`，在同目录放一个同名代理 `decompile.exe`。Java 侧调用路径完全不变（`runtime.exec(exepath)` 仍然启动名为 `decompile.exe` 的文件），因此 Ghidra 源码、构建脚本、测试代码均无需修改。

### 1.2 为什么零侵入

- `DecompileProcessFactory` 通过 `Application.getOSFile("decompile.exe")` 定位 exe，然后 `runtime.exec(exepath)` 启动；进程 stdin/stdout 走字节管道（见 §1.4 伪代码）。
- 替换发生在**磁盘布局层**，Java 看到的仍是 `decompile.exe` 这个文件名与同一套管道语义。
- 录制模式与回放模式由代理自身依据环境变量/命令行参数切换，对 Java 不可见。

### 1.3 两种模式

| 模式 | 触发方式 | 行为 |
|---|---|---|
| record | 环境变量 `CAPTURE_MODE=record` | 代理把 stdin 字节流原样落盘为请求文件，转发给 `decompile_real.exe`，把 stdout/stderr/退出码记录为期望输出，最后写出 manifest 条目 |
| replay | 环境变量 `CAPTURE_MODE=replay`（默认） | 代理不启动真 exe，按请求指纹查夹具，命中则回放 stdout/stderr/退出码；未命中则 fail-closed（非零退出 + 明确错误），禁止静默回退到真 exe |

### 1.4 伪代码骨架（Java，推荐实现方式）

代理用 Java 单文件源码模式实现并封装为 `decompile.exe`（`java DecompileProxy.java` 或 jlink 出的启动器）：
理由是它在**字节管道**与**并发排空**上语义最稳，可直接复用 Ghidra 已有的 JDK 环境，无需新增依赖。

```java
// DecompileProxy.java —— 编译/封装为 decompile.exe
public class DecompileProxy {
  public static void main(String[] args) throws Exception {
    String mode = System.getenv().getOrDefault("CAPTURE_MODE", "replay");
    byte[] req = System.in.readAllBytes();            // 字节读入，不做字符解码
    String dir = System.getenv().getOrDefault("CAPTURE_OUT", ".");

    if (mode.equals("record")) {
      String selfDir = selfDirFromCodeSource();      // 派生自代理自身位置
      var pb = new ProcessBuilder(realExe(selfDir).getPath(), args); // 真 exe 同目录
      pb.redirectErrorStream(false);
      Process p = pb.start();
      // 并发排空：主线程写 stdin，另起线程读 stdout/stderr，防管道死锁
      var outBuf = new ByteArrayOutputStream();
      var errBuf = new ByteArrayOutputStream();
      Thread t1 = pump(p.getInputStream(), outBuf);
      Thread t2 = pump(p.getErrorStream(), errBuf);
      p.getOutputStream().write(req);                // 转发原始字节
      p.getOutputStream().close();
      int code = p.waitFor();
      t1.join(); t2.join();
      writeFixture(dir, req, args, outBuf.toByteArray(), errBuf.toByteArray(), code);
      System.out.write(outBuf.toByteArray());        // 同时把真输出还给 Java
      System.err.write(errBuf.toByteArray());
      System.exit(code);
    }

    // replay：查 manifest → 写 out/err → System.exit(exitcode)
    // 未命中：System.err.printf("CAPTURE MISS: %s %s%n", fp(req, args), java.util.Arrays.toString(args));
    //         System.exit(3);   // fail-closed，绝不回退真 exe
  }
  static void pump(InputStream in, ByteArrayOutputStream sink) { /* in.transferTo(sink) */ }
  static String fp(byte[] req, String[] args) { /* SHA-256(req | '\0' | normalized args | '\0' | exeVersion) */ }
  static String selfDirFromCodeSource() { /* new File(DecompileProxy.class.getProtectionDomain()
      .getCodeSource().getLocation().toURI()).getParent(); —— 启动时 O(1) */ }
  static File realExe(String selfDir) { return new File(selfDir, "decompile_real.exe"); }
  // 代理与真 exe 同目录：Java 通过 Application.getOSFile 找到的是
  // Ghidra/Features/Decompiler/build/os/win_x86_64/decompile.exe（开发态）。
  // 注意 runtime.exec 继承 Java 的 cwd，不保证等于 exe 目录；
  // 用 getProtectionDomain().getCodeSource().getLocation() 派生 selfDir。
}
```

注意点（对应风险表）：
- **并发排空 stdout+stderr**：单线程顺序读会在大输出下与 stdin 写入互等（管道死锁）。
- **stdin 必须先全部读完再写子进程**：Java 的 `p.getOutputStream().write(req)` 与读线程并行即可，不要在同一线程先写满再读。
- **退出码原样透传**：`System.exit(code)`，不要归一化。
- **回放 O(1) 路径**：`setup()` 只做 `waitFor(200ms)` + `isAlive()`（DecompileProcess.java:155-167），代理启动后应立即阻塞读 stdin，禁止在启动路径做慢初始化。

Java 侧无需改动，调用方仍是：

```java
// DecompileProcessFactory.getExePath()（DecompileProcessFactory.java:66-67）
File file = Application.getOSFile(exeName);   // exeName = "decompile.exe"（Windows）
exepath = file.getAbsolutePath();
// DecompileProcess.setup()（DecompileProcess.java:151-165）
nativeProcess = runtime.exec(exepath);        // 启动名为 decompile.exe 的代理
nativeIn  = nativeProcess.getInputStream();   // 请求：Java 写入的 stdin
nativeOut = nativeProcess.getOutputStream();  // 响应：代理转发的 stdout
// 注意 setup() 仅 waitFor(200ms) 后检查 isAlive()（第155/167行）
```

## 2. 录制 SOP（命令级步骤）

1. **就地隔离替换（推荐）**：备份并替换 Java 实际解析到的 exe 目录，即 `Ghidra/Features/Decompiler/build/os/win_x86_64/`：
   ```powershell
   $d = 'D:\prog\github\ghidra\Ghidra\Features\Decompiler\build\os\win_x86_64'
   Move-Item "$d\decompile.exe" "$d\decompile_real.exe"   # 真 exe 改名，Java 不感知
   Copy-Item  .\DecompileProxy.exe "$d\decompile.exe"     # 代理占同名位置
   ```
   - 生产代码零改动：`DecompileProcessFactory` 仍解析 `decompile.exe`，`DecompileProcess` 仍 `runtime.exec(exepath)`。
   - 备份原 exe 以便恢复；代理目录不要放在 `docs/stage0/golden/`（Java 不会去那里找）。
2. **设置录制环境变量**（进程级，避免污染全局）：
   ```powershell
   $env:CAPTURE_MODE = 'record'
   $env:CAPTURE_OUT  = 'D:\prog\github\ghidra\docs\stage0\golden'
   ```
3. **启动 Ghidra / 运行目标用例**（headless 分析器或 JUnit 用例），对应用例中的每个二进制样本执行去编译。
4. **每个请求产生一个夹具目录**：`req.bin`（stdin 原始字节）、`out.bin`（stdout）、`err.bin`（stderr）、`exitcode`（文本整数）、`meta.json`（命令参数、exe 版本、时间戳、样本 SHA-256、请求 SHA-256）。
5. **校验录制完整性**：确认夹具数量等于用例数，且没有 `exitcode != 0` 的意外失败。
6. **关闭录制**：`$env:CAPTURE_MODE = 'replay'`；再次运行同一批用例，确认全部命中夹具、输出逐字节一致。
7. **提交**：只提交夹具与 manifest，不提交 `decompile_real.exe` 与 `DecompileProxy.exe`（体积大、平台相关，走 separate artifact 或 .gitignore）。恢复现场：
   ```powershell
   Remove-Item "$d\decompile.exe"
   Move-Item  "$d\decompile_real.exe" "$d\decompile.exe"
   ```

## 3. 回放夹具设计

- **请求指纹（key）**：`SHA-256(stdin 原始字节 + '\0' + 规范化后的参数列表 + '\0' + exe 版本号)`。用规范化参数（排序、去空白差异）避免无害差异导致 miss。
- **夹具粒度**：一个请求 = 一个夹具目录。理由：stdin 是二进制的反编译请求，一次调用对应一个函数/命名空间，粒度天然。
- **回放语义**：逐字节写出 `out.bin`/`err.bin`，以 `exitcode` 退出；不重新解析、不做任何文本转换。
- **miss 处理（fail-closed）**：未命中 → 退出码 `3`，stderr 打印 `CAPTURE MISS: <fingerprint> <argv>`。**绝不**回退到真 exe，否则测试会悄悄退化为集成测试。
- **易变性字段**：`meta.json` 中的时间戳、绝对路径不得参与指纹；夹具比对时排除。
- **大小与格式**：stdout 可能是 C 代码文本或二进制 p-code 传输流，一律当字节处理；禁止 CRLF/LF 归一化。

## 4. golden 目录 / manifest 方案（x86-64 + ARM）

### 4.1 目录布局

```
docs/stage0/golden/
  manifest.json                      # 夹具清单（版本、条目、指纹）
  x86_64/
    <sample-id>/<request-id>/        # req.bin out.bin err.bin exitcode meta.json
  arm64/
    <sample-id>/<request-id>/
```

> `_toolchain/`（代理与 `decompile_real.exe`）不入库，放在 build 目录或 CI artifact 中。

### 4.2 manifest.json（示意）

```json
{
  "schema": 1,
  "exe": { "name": "decompile.exe", "version": "<ghidra tag + commit>", "platform": "win_x86_64" },
  "arch": ["x86_64", "arm64"],
  "output": ["pcode", "c"],
  "entries": [
    {
      "id": "hello-x64-fn0",
      "arch": "x86_64",
      "sample": "samples/hello.exe",
      "sample_sha256": "…",
      "request_sha256": "…",
      "argv": ["…"],
      "outputs": { "pcode": "x86_64/hello-x64-fn0/req/pcode.bin", "c": "…/c.txt" },
      "exitcode": 0,
      "golden_of": "ghidra-<tag>"
    }
  ]
}
```

### 4.3 覆盖矩阵

- **架构**：x86-64、ARM64 各至少 1 个样本，含 1 个故意失败的请求（校验错误路径与退出码）。
- **输出类型**：p-code（二进制传输）+ C（文本），二者分别存为独立夹具。
- **门禁**：CI 中先跑 replay 全绿，再以真实 exe 跑一次做二次确认（可选、非阻塞）。

## 5. 风险表

| 风险 | 现象 | 影响 | 缓解 |
|---|---|---|---|
| 管道缓冲 / 死锁 | 代理或真 exe 写 stdout 满而 Java 仍写 stdin，双方互等 | 录制卡死、CI 挂起 | 两个读线程并发排空 stdout/stderr（`transferTo`），主线程写 stdin；超时（如 120s）kill 子进程 |
| 时序差异 | 录制时进程启动/调度抖动，回放按字节比对却偶发差异 | 偶发 miss 或误判 | 指纹只含请求不含时间；回放是纯查表，无并发/调度依赖；输出逐字节比对 |
| 二进制安全 | 用文本流读写导致 CRLF 转换、编码错乱、NUL 截断 | stdout 被改写，比对失败 | 全程 `readAllBytes()`/`write(byte[])`；禁用文本模式与 `Reader/Writer`；哈希用原始字节 |
| 并发 | 多测试用例并行跑同一代理目录，夹具写冲突/读半写 | 随机 miss、脏夹具 | 录制时按 request-id 唯一目录写、写临时文件再原子改名；回放只读；CI 串行录制或每 worker 独立输出目录 |
| 代理自身崩溃 | 代理异常退出返回非预期码 | 测试全红且难定位 | 代理捕获所有异常，统一退出码约定（0 成功 / 3 miss / 4 代理错误）；日志落盘 |
| 启动期假死 | `setup()` 仅 `waitFor(200ms)` + `isAlive()` 判活（DecompileProcess.java:155-167），回放查表慢于 200ms 会被误判为"未 alive" | 启动失败误报 | 回放路径必须 O(1) 完成首字节前保持进程存活；代理启动后立刻进入读 stdin 阻塞；避免在代理里做磁盘扫描/网络/构建；必要时先读 manifest 到内存再阻塞 |
| 真 exe 路径泄漏 | 代理硬编码绝对路径在别的机器不存在 | 录制不可复现 | 从代理自身 `CodeSource`/`argv[0]` 派生同目录的 `decompile_real.exe`；文档固定相对布局 |
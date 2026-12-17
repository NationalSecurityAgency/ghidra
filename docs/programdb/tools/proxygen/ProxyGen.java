import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;

import emit.Backend;
import emit.JavaBackend;
import model.Manifest;
import model.ProxyException;
import model.Surface;
import plan.Plan;
import source.JavaBytecodeSource;
import verify.AbiVerifier;
import verify.Delta;
import verify.JavaBytecodeVerifier;
import verify.Verifier;

/**
 * proxygen：S-1 生成式 proxy 的工具链（M0）。
 *
 * <p>用 JDK 25 多文件源码启动：
 * <pre>
 * java docs/programdb/tools/proxygen/ProxyGen.java --check \
 *      --manifest docs/programdb/tools/proxygen/fixture/manifest.json \
 *      --plan docs/programdb/tools/proxygen/fixture/plan.json \
 *      --type-map docs/programdb/tools/proxygen/fixture/type-map.json \
 *      --out docs/programdb/tools/proxygen/fixture/generated/java
 * </pre>
 *
 * <p>三种模式共用同一份内存模型（§D4）：
 * <ul>
 * <li>{@code --emit-manifest}：字节码 → 清单（canonical JSON + SHA-256）
 * <li>{@code --verify-classes}：字节码 declared 面 vs 清单 → {@code E_SIGNATURE_DRIFT}
 * <li>{@code --emit}：清单 + 计划 + 类型表 → 生成物
 * <li>{@code --check}：生成两次互比（{@code E_DETERMINISM}），再与入库生成物逐字节比较
 * （{@code E_GENERATED_DRIFT}）
 * </ul>
 *
 * <p>失败关闭：任何 {@code E_*} 都非零退出（1＝漂移/违约，2＝工具错误），不"跳过并继续"。
 * 不写时间戳、主机名、绝对路径、git 元数据；输出与 Locale/时区/文件遍历顺序无关。
 */
public final class ProxyGen {

	/** 退出码：0 通过、1 漂移/违约、2 工具错误。 */
	private static final int OK = 0;
	private static final int DRIFT = 1;
	private static final int TOOL = 2;

	private ProxyGen() {
	}

	public static void main(String[] args) {
		try {
			System.exit(run(args));
		}
		catch (ProxyException e) {
			System.err.println(e);
			System.exit(e.exitCode());
		}
		catch (RuntimeException | IOException e) {
			System.err.println("E_TOOL: " + e);
			System.exit(TOOL);
		}
	}

	static int run(String[] args) throws IOException {
		Args a = Args.parse(args);
		if (a.delta != null && !"--verify-classes".equals(a.mode)) {
			throw new ProxyException("E_USAGE", "--delta only applies to --verify-classes", TOOL);
		}
		switch (a.mode) {
			case "--emit-manifest":
				return emitManifest(a);
			case "--verify-classes":
				return verifyClasses(a);
			case "--emit":
				return emit(a);
			case "--check":
				return check(a);
			default:
				throw new ProxyException("E_USAGE", "unknown mode: " + a.mode + "\n" + Args.USAGE,
					TOOL);
		}
	}

	// ---------------------------------------------------------------- 模式

	private static int emitManifest(Args a) throws IOException {
		List<Surface.Type> entries = new JavaBytecodeSource(a.classes, a.includes).read();
		String text = Manifest.text(entries, a.sourceKind, a.apiSet, a.frozenAt,
			Manifest.GENERATOR_VERSION, jdkFeature());
		Path out = a.requireOut();
		write(out, text);
		Manifest.Parsed parsed = Manifest.parse(text);
		System.out.println("emit-manifest: entries=" + entries.size() + " members=" +
			countMembers(entries) + " sha256=" + parsed.sha256() + " out=" + out);
		return OK;
	}

	private static int verifyClasses(Args a) throws IOException {
		Manifest.Parsed parsed = readManifest(a.requireManifest());
		checkJdk(parsed.jdk());
		if ((a.plan == null) != (a.typeMap == null)) {
			throw new ProxyException("E_USAGE",
				"--plan and --type-map must be given together (Mode B super projection)", TOOL);
		}
		List<Surface.Type> actual = new JavaBytecodeSource(a.classes, a.includes).read();
		List<Surface.Type> expected = parsed.entries();
		String planNote = "";
		if (a.plan != null) {
			Map<String, Surface.Type> full = fullScan(a);
			Plan plan = Plan.parse(read(a.plan), read(a.typeMap), parsed.entries(), full);
			expected = projectPlan(plan, expected, full, actual);
			planNote = " plan=" + a.plan;
		}
		Verifier verifier = verifier(a.sourceKind);
		List<String> diffs;
		String deltaNote = "";
		if (a.delta != null) {
			if (!Verifier.JAVA_BYTECODE.equals(a.sourceKind)) {
				throw new ProxyException("E_USAGE",
					"--delta only applies to --source-kind java-bytecode", TOOL);
			}
			Delta delta = Delta.parse(read(a.delta), parsed.entries());
			List<String> stale = delta.stale(actual);
			if (!stale.isEmpty()) {
				for (String s : stale) {
					System.err.println("  " + s);
				}
				throw new ProxyException("E_DELTA_STALE", stale.size() +
					" stale delta entr(ies): the approved surface is not in this bytecode", DRIFT);
			}
			diffs = delta.compare(expected, actual);
			deltaNote = " delta=" + a.delta + " approvedClasses=" + delta.approvedClasses() +
				" approvedMembers=" + delta.approvedMembers() +
				(delta.outOfScope() > 0 ? " outOfScope=" + delta.outOfScope() : "");
		}
		else {
			diffs = verifier.compare(expected, actual);
		}
		if (!diffs.isEmpty()) {
			for (String d : diffs) {
				System.err.println("  " + d);
			}
			throw new ProxyException(verifier.driftCode(), diffs.size() +
				" declared-surface difference(s) between manifest and bytecode", DRIFT);
		}
		System.out.println("verify-classes: entries=" + parsed.entries().size() + " members=" +
			countMembers(parsed.entries()) + " drift=0 source=" + verifier.sourceKind() + planNote +
			deltaNote);
		return OK;
	}

	/**
	 * 计划里的 {@code mode=proxy} 类：把期望侧 super 投影为计划的 base，并对 base 做三道门禁。
	 *
	 * <p>门禁（失败关闭，退出码 1）：base 不得有 public/protected 修饰符（包可见，进不了
	 * 签名面）、base 不得出现在实际签名面里（无清单外 public 继承）、base 不得声明与壳同
	 * 名同描述符的字段/方法（C1，避免 wire 回调环）。构造器不参与 C1：delegate 路线要求
	 * base 有同描述符的包可见构造器。
	 */
	private static List<Surface.Type> projectPlan(Plan plan, List<Surface.Type> expected,
			Map<String, Surface.Type> full, List<Surface.Type> actual) {
		Map<String, Surface.Type> actualByFqn = new LinkedHashMap<>();
		for (Surface.Type t : actual) {
			actualByFqn.put(t.fqn, t);
		}
		List<Surface.Type> out = new ArrayList<>(expected);
		for (Plan.ClassPlan cp : plan.classes()) {
			if (!"proxy".equals(cp.mode())) {
				continue;
			}
			if (cp.base() == null) {
				continue;
			}
			int index = -1;
			for (int i = 0; i < out.size(); i++) {
				if (out.get(i).fqn.equals(cp.fqn())) {
					index = i;
					break;
				}
			}
			if (index < 0) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"plan class is not in the manifest: " + cp.fqn(), TOOL);
			}
			Surface.Type t = out.get(index);
			if (cp.base().equals(t.superName)) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"super projection for " + cp.fqn() + " is a no-op: super is already " + cp.base(),
					TOOL);
			}
			Surface.Type base = full.get(cp.base());
			if (base == null) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"base class " + cp.base() + " of " + cp.fqn() + " is not in the scanned bytecode",
					TOOL);
			}
			for (String m : base.modifiers) {
				if ("public".equals(m) || "protected".equals(m)) {
					throw new ProxyException("E_BASE_VISIBLE",
						"Mode B base " + cp.base() + " declares " + m +
							" visibility; the base must be package-visible",
						DRIFT);
				}
			}
			if (actualByFqn.containsKey(cp.base())) {
				throw new ProxyException("E_BASE_VISIBLE",
					"Mode B base " + cp.base() + " appears in the signature surface " +
						"(out-of-manifest public super)",
					DRIFT);
			}
			Set<String> baseMembers = new java.util.HashSet<>();
			for (Surface.Member m : base.members) {
				if (m.kind == Surface.MemberKind.FIELD || m.kind == Surface.MemberKind.METHOD) {
					baseMembers.add(m.name + m.descriptor);
				}
			}
			for (Surface.Member m : t.members) {
				if ((m.kind == Surface.MemberKind.FIELD || m.kind == Surface.MemberKind.METHOD) &&
					baseMembers.contains(m.name + m.descriptor)) {
					throw new ProxyException("E_BASE_MEMBER_OVERLAP",
						"Mode B base " + cp.base() + " declares " + m.name + m.descriptor +
							", which is also a declared member of " + cp.fqn(),
						DRIFT);
				}
			}
			out.set(index, Manifest.projectSuper(t, cp.base()));
		}
		return out;
	}

	private static Map<String, Surface.Type> fullScan(Args a) {
		Map<String, Surface.Type> out = new LinkedHashMap<>();
		for (Surface.Type t : new JavaBytecodeSource(a.classes, a.includes).readAll()) {
			out.put(t.fqn, t);
		}
		return out;
	}

	private static int emit(Args a) throws IOException {
		Inputs in = inputs(a);
		Map<String, String> files = generate(in);
		Path out = a.requireOut();
		for (Map.Entry<String, String> e : files.entrySet()) {
			write(out.resolve(e.getKey()), e.getValue());
		}
		System.out.println("emit: files=" + files.size() + " manifest=" + in.manifestSha() +
			" out=" + out);
		return OK;
	}

	private static int check(Args a) throws IOException {
		Inputs in = inputs(a);
		Map<String, String> first = generate(in);
		Map<String, String> second = generate(in);
		List<String> unstable = diffMaps(first, second);
		if (!unstable.isEmpty()) {
			for (String d : unstable) {
				System.err.println("  " + d);
			}
			throw new ProxyException("E_DETERMINISM",
				"two generations from the same inputs differ (" + unstable.size() + " file(s))",
				DRIFT);
		}

		Path out = a.requireOut();
		List<String> drift = new ArrayList<>();
		for (Map.Entry<String, String> e : first.entrySet()) {
			Path committed = out.resolve(e.getKey());
			if (!Files.isRegularFile(committed)) {
				drift.add("missing generated file: " + e.getKey());
				continue;
			}
			String actual = Files.readString(committed, StandardCharsets.UTF_8);
			if (!actual.equals(e.getValue())) {
				drift.add("generated file differs: " + e.getKey() + firstDifference(actual, e.getValue()));
			}
		}
		for (String orphan : orphans(out, first.keySet())) {
			drift.add("generated file is not produced by the plan: " + orphan);
		}
		if (!drift.isEmpty()) {
			for (String d : drift) {
				System.err.println("  " + d);
			}
			throw new ProxyException("E_GENERATED_DRIFT",
				"committed generation differs from a fresh run (" + drift.size() + " file(s)); " +
					"run --emit and commit the result",
				DRIFT);
		}
		System.out.println("check: files=" + first.size() + " manifest=" + in.manifestSha() +
			" determinism=identical drift=0");
		return OK;
	}

	// ---------------------------------------------------------------- 输入

	/** 生成输入（六元组的全部成员）。 */
	private record Inputs(List<Surface.Type> entries, Plan plan, String manifestSha, String planSha,
			String typeMapSha, String generatorVersion, String jdk) {
	}

	private static Inputs inputs(Args a) throws IOException {
		String manifestText = read(a.requireManifest());
		Manifest.Parsed parsed = Manifest.parse(manifestText);
		checkJdk(parsed.jdk());
		String planText = read(a.requirePlan());
		String typeMapText = read(a.requireTypeMap());
		Map<String, Surface.Type> full = a.classes.isEmpty() ? null : fullScan(a);
		Plan plan = Plan.parse(planText, typeMapText, parsed.entries(), full);
		return new Inputs(parsed.entries(), plan, parsed.sha256(), Manifest.sha256Hex(planText),
			Manifest.sha256Hex(typeMapText), Manifest.GENERATOR_VERSION, parsed.jdk());
	}

	/** 按 plan 的 {@code backends} 选择后端；未实现的后端显式失败（§13.3.2）。 */
	private static Map<String, String> generate(Inputs in) {
		Set<String> requested = new LinkedHashSet<>();
		for (Plan.ClassPlan cp : in.plan().classes()) {
			requested.addAll(cp.backends());
		}
		Map<String, String> out = new TreeMap<>();
		for (String id : requested) {
			Backend backend = backend(id);
			Map<String, String> files = backend.emit(new Backend.Inputs(in.entries(), in.plan(),
				in.manifestSha(), in.planSha(), in.typeMapSha(), in.generatorVersion(), in.jdk()));
			for (Map.Entry<String, String> e : files.entrySet()) {
				if (out.put(e.getKey(), e.getValue()) != null) {
					throw new ProxyException("E_GENERATED_DRIFT",
						"two backends produce the same path: " + e.getKey(), DRIFT);
				}
			}
		}
		return out;
	}

	private static Backend backend(String id) {
		if (Backend.JAVA.equals(id)) {
			return new JavaBackend();
		}
		throw new ProxyException("E_BACKEND_UNAVAILABLE",
			"backend '" + id + "' is not implemented in M0 (available: " + Backend.JAVA + ")", TOOL);
	}

	private static Verifier verifier(String sourceKind) {
		if (Verifier.JAVA_BYTECODE.equals(sourceKind)) {
			return new JavaBytecodeVerifier();
		}
		if (Verifier.ABI.equals(sourceKind)) {
			return new AbiVerifier();
		}
		throw new ProxyException("E_SOURCE_KIND_UNKNOWN",
			"unknown --source-kind: " + sourceKind, TOOL);
	}

	// ---------------------------------------------------------------- 工具

	private static String jdkFeature() {
		return String.valueOf(Runtime.version().feature());
	}

	private static void checkJdk(String recorded) {
		if (recorded != null && !recorded.equals(jdkFeature())) {
			throw new ProxyException("E_JDK_MISMATCH",
				"manifest was frozen with jdk=" + recorded + " but this runtime is jdk=" +
					jdkFeature(),
				TOOL);
		}
	}

	static List<String> diffMaps(Map<String, String> a, Map<String, String> b) {
		List<String> out = new ArrayList<>();
		Set<String> keys = new LinkedHashSet<>(a.keySet());
		keys.addAll(b.keySet());
		for (String k : new java.util.TreeSet<>(keys)) {
			String x = a.get(k);
			String y = b.get(k);
			if (x == null) {
				out.add("only in second run: " + k);
			}
			else if (y == null) {
				out.add("only in first run: " + k);
			}
			else if (!x.equals(y)) {
				out.add("differs between runs: " + k);
			}
		}
		return out;
	}

	private static String firstDifference(String actual, String expected) {
		int limit = Math.min(actual.length(), expected.length());
		for (int i = 0; i < limit; i++) {
			if (actual.charAt(i) != expected.charAt(i)) {
				return " at offset " + i;
			}
		}
		return " (length " + actual.length() + " != " + expected.length() + ")";
	}

	/** 入库目录里存在但本次不再生成的文件（孤儿）同样算漂移。 */
	private static List<String> orphans(Path out, Set<String> produced) throws IOException {
		List<String> orphans = new ArrayList<>();
		if (!Files.isDirectory(out)) {
			return orphans;
		}
		try (Stream<Path> walk = Files.walk(out)) {
			walk.filter(Files::isRegularFile).forEach(p -> {
				String rel = out.relativize(p).toString().replace('\\', '/');
				if (rel.endsWith(".java") && !produced.contains(rel)) {
					orphans.add(rel);
				}
			});
		}
		orphans.sort(String::compareTo);
		return orphans;
	}

	private static long countMembers(List<Surface.Type> entries) {
		long n = 0;
		for (Surface.Type t : entries) {
			n += t.members.size();
		}
		return n;
	}

	private static Manifest.Parsed readManifest(Path path) throws IOException {
		if (!Files.isRegularFile(path)) {
			throw new ProxyException("E_MANIFEST_MISSING", "manifest does not exist: " + path,
				TOOL);
		}
		return Manifest.parse(read(path));
	}

	private static String read(Path path) throws IOException {
		if (!Files.isRegularFile(path)) {
			throw new ProxyException("E_MANIFEST_MISSING", "input does not exist: " + path, TOOL);
		}
		return Files.readString(path, StandardCharsets.UTF_8);
	}

	private static void write(Path path, String text) throws IOException {
		Path parent = path.getParent();
		if (parent != null) {
			Files.createDirectories(parent);
		}
		Files.writeString(path, text, StandardCharsets.UTF_8);
	}

	// ---------------------------------------------------------------- 参数

	/** 命令行参数（无第三方依赖；{@code --classes}/{@code --include} 可跟多个值）。 */
	static final class Args {

		static final String USAGE = """
				usage:
				  ProxyGen --emit-manifest --classes <dir>... [--include <glob,...>] --out <manifest.json>
				                           [--api-set <name>] [--frozen-at <label>]
				  ProxyGen --verify-classes --manifest <manifest.json> --classes <dir>...
				                           [--include <glob,...>] [--source-kind java-bytecode|abi]
				                           [--delta <t1-delta.json>]
				                           [--plan <p> --type-map <t>]
				  ProxyGen --emit  --manifest <m> --plan <p> --type-map <t> --out <dir>
				                           [--classes <dir>...] [--include <glob,...>]
				  ProxyGen --check --manifest <m> --plan <p> --type-map <t> --out <dir>
				                           [--classes <dir>...] [--include <glob,...>]

				exit codes: 0 pass, 1 drift/violation, 2 tool error
				""";

		String mode = "";
		final List<Path> classes = new ArrayList<>();
		final List<String> includes = new ArrayList<>();
		Path out;
		Path manifest;
		Path plan;
		Path typeMap;
		Path delta;
		String apiSet = "unspecified";
		String frozenAt = "unspecified";
		String sourceKind = Verifier.JAVA_BYTECODE;

		static Args parse(String[] argv) {
			Args a = new Args();
			for (int i = 0; i < argv.length; i++) {
				String arg = argv[i];
				switch (arg) {
					case "--emit-manifest", "--verify-classes", "--emit", "--check" -> {
						if (!a.mode.isEmpty()) {
							throw new ProxyException("E_USAGE", "only one mode at a time", TOOL);
						}
						a.mode = arg;
					}
					case "--classes" -> {
						int taken = 0;
						while (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
							a.classes.add(Path.of(argv[++i]));
							taken++;
						}
						if (taken == 0) {
							throw new ProxyException("E_USAGE", "--classes needs a directory", TOOL);
						}
					}
					case "--include" -> {
						int taken = 0;
						while (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
							for (String g : argv[++i].split(",")) {
								if (!g.isBlank()) {
									a.includes.add(g.trim());
								}
							}
							taken++;
						}
						if (taken == 0) {
							throw new ProxyException("E_USAGE", "--include needs a glob", TOOL);
						}
					}
					case "--out" -> a.out = Path.of(next(argv, ++i, arg));
					case "--manifest" -> a.manifest = Path.of(next(argv, ++i, arg));
					case "--plan" -> a.plan = Path.of(next(argv, ++i, arg));
					case "--type-map" -> a.typeMap = Path.of(next(argv, ++i, arg));
					case "--delta" -> a.delta = Path.of(next(argv, ++i, arg));
					case "--api-set" -> a.apiSet = next(argv, ++i, arg);
					case "--frozen-at" -> a.frozenAt = next(argv, ++i, arg);
					case "--source-kind" -> a.sourceKind = next(argv, ++i, arg);
					case "--help", "-h" -> throw new ProxyException("E_USAGE", USAGE, OK);
					default -> throw new ProxyException("E_USAGE",
						"unknown argument: " + arg + "\n" + USAGE, TOOL);
				}
			}
			if (a.mode.isEmpty()) {
				throw new ProxyException("E_USAGE", "no mode given\n" + USAGE, TOOL);
			}
			return a;
		}

		private static String next(String[] argv, int i, String flag) {
			if (i >= argv.length) {
				throw new ProxyException("E_USAGE", flag + " needs a value", TOOL);
			}
			return argv[i];
		}

		Path requireOut() {
			if (out == null) {
				throw new ProxyException("E_USAGE", "this mode requires --out", TOOL);
			}
			return out;
		}

		Path requireManifest() {
			if (manifest == null) {
				throw new ProxyException("E_USAGE", "this mode requires --manifest", TOOL);
			}
			return manifest;
		}

		Path requirePlan() {
			if (plan == null) {
				throw new ProxyException("E_USAGE", "this mode requires --plan", TOOL);
			}
			return plan;
		}

		Path requireTypeMap() {
			if (typeMap == null) {
				throw new ProxyException("E_USAGE", "this mode requires --type-map", TOOL);
			}
			return typeMap;
		}
	}

	/** 保留：供脚本判断工具版本。 */
	static Map<String, String> versionInfo() {
		Map<String, String> m = new LinkedHashMap<>();
		m.put("generator", Manifest.GENERATOR_VERSION);
		m.put("jdk", jdkFeature());
		return m;
	}
}

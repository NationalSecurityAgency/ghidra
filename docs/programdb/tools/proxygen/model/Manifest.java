package model;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * 清单 {@code ghidra.proxy.manifest/1} 的写出与解析（§3.3）。
 *
 * <p>规则：entries 按 fqn 码点升序；members 按 (kind rank, name, descriptor) 升序；
 * 字段序固定；UTF-8/LF/2 空格/末换行；不写时间戳、主机名、绝对路径；{@code sha256}
 * 是"去掉该字段后的 canonical bytes"的 SHA-256。
 */
public final class Manifest {

	public static final String FORMAT = "ghidra.proxy.manifest/1";
	public static final String GENERATOR_VERSION = "1.0.0";
	public static final String JDK = "25";

	private Manifest() {
	}

	/** 成员排序：kind rank → name → descriptor。 */
	public static Comparator<Surface.Member> MEMBER_ORDER = Comparator
			.comparingInt((Surface.Member m) -> m.kind.ordinal())
			.thenComparing(m -> m.name)
			.thenComparing(m -> m.descriptor);

	/** 类排序：fqn 码点升序。 */
	public static Comparator<Surface.Type> TYPE_ORDER = (a, b) -> a.fqn.compareTo(b.fqn);

	/**
	 * 生成清单文本（含 sha256 行）。
	 *
	 * @param entries 声明面（顺序不限，本方法先排序）
	 * @param sourceKind 来源种类，一期固定 {@code java-bytecode}
	 * @param apiSet 清单所属面（M0 为 fixture，M1 为 ls1-memory）
	 * @param frozenAt 冻结锚点（人类可读标签，不含时间戳）
	 * @param generatorVersion 生成器版本（六元组之一）
	 * @param jdk JDK 主版本（六元组之一）
	 * @return canonical 文本
	 */
	public static String text(List<Surface.Type> entries, String sourceKind, String apiSet,
			String frozenAt, String generatorVersion, String jdk) {
		Json root = header(sourceKind, apiSet, frozenAt, generatorVersion, jdk, entries);
		String body = root.write();
		String hash = sha256Hex(body);
		root.put("sha256", hash);
		return root.write();
	}

	private static Json header(String sourceKind, String apiSet, String frozenAt,
			String generatorVersion, String jdk, List<Surface.Type> entries) {
		Json root = Json.obj();
		root.put("format", FORMAT);
		root.put("generator", Json.obj()
				.put("name", Surface.GENERATOR_NAME)
				.put("version", generatorVersion)
				.put("jdk", jdk));
		root.put("source", Json.obj()
				.put("kind", sourceKind)
				.put("apiSet", apiSet)
				.put("frozenAt", frozenAt));
		Json list = Json.arr();
		List<Surface.Type> sorted = new ArrayList<>(entries);
		sorted.sort(TYPE_ORDER);
		for (Surface.Type t : sorted) {
			list.add(typeJson(t));
		}
		root.put("entries", list);
		return root;
	}

	/** 单个类的清单形态（字段序固定）。 */
	public static Json typeJson(Surface.Type t) {
		Json o = Json.obj();
		o.put("fqn", t.fqn);
		o.put("kind", t.kind);
		o.put("modifiers", strings(t.modifiers));
		o.put("signature", t.signature);
		o.put("super", t.superName);
		o.put("interfaces", strings(t.interfaces));
		Json anns = Json.arr();
		for (Surface.Annotation a : t.annotations) {
			anns.add(annotationJson(a));
		}
		o.put("annotations", anns);
		Json arr = Json.arr();
		List<Surface.Member> sorted = new ArrayList<>(t.members);
		sorted.sort(MEMBER_ORDER);
		for (Surface.Member m : sorted) {
			arr.add(memberJson(m));
		}
		o.put("members", arr);
		// 嵌套关系是采集产物（来源信息），不影响签名面比较，但必须入库以免重跑漂移。
		o.put("outer", t.outer);
		return o;
	}

	private static Json memberJson(Surface.Member m) {
		Json o = Json.obj();
		o.put("kind", m.kind.name().toLowerCase(java.util.Locale.ROOT));
		o.put("name", m.name);
		o.put("descriptor", m.descriptor);
		o.put("signature", m.signature);
		o.put("modifiers", strings(m.modifiers));
		o.put("throws", strings(m.throwsTypes));
		Json anns = Json.arr();
		for (Surface.Annotation a : m.annotations) {
			anns.add(annotationJson(a));
		}
		o.put("annotations", anns);
		o.put("parameters", strings(m.parameters));
		o.put("default", Json.of(m.isDefault));
		o.put("bridge", Json.of(m.bridge));
		o.put("synthetic", Json.of(m.synthetic));
		o.put("constant", m.constant);
		return o;
	}

	private static Json annotationJson(Surface.Annotation a) {
		Json o = Json.obj();
		o.put("type", a.type);
		Json els = Json.arr();
		for (Surface.Element e : a.elements) {
			Json eo = Json.obj();
			eo.put("name", e.name);
			eo.put("value", valueJson(e.value));
			els.add(eo);
		}
		o.put("elements", els);
		return o;
	}

	private static Json valueJson(Surface.Value v) {
		Json o = Json.obj();
		o.put("kind", v.kind);
		o.put("text", v.text);
		if (!v.items.isEmpty()) {
			Json items = Json.arr();
			for (Surface.Value c : v.items) {
				items.add(valueJson(c));
			}
			o.put("items", items);
		}
		return o;
	}

	private static Json strings(List<String> values) {
		Json a = Json.arr();
		for (String s : values) {
			a.add(s);
		}
		return a;
	}

	public static String sha256Hex(String text) {
		return sha256Hex(text.getBytes(StandardCharsets.UTF_8));
	}

	public static String sha256Hex(byte[] bytes) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			byte[] digest = md.digest(bytes);
			StringBuilder sb = new StringBuilder(digest.length * 2);
			for (byte b : digest) {
				sb.append(Character.forDigit((b >> 4) & 0xf, 16));
				sb.append(Character.forDigit(b & 0xf, 16));
			}
			return sb.toString();
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 unavailable", e);
		}
	}

	// ---------------------------------------------------------------- 解析

	/** 清单解析结果；{@code sha256} 是清单自带的权威 hash。 */
	public record Parsed(String sourceKind, String apiSet, String frozenAt, String jdk,
			String sha256, List<Surface.Type> entries) {
	}

	/**
	 * 解析并校验清单：format、sha256 自洽、必填字段存在。
	 *
	 * @throws ProxyException 版本未知（E_MANIFEST_VERSION）或 hash 不符（E_MANIFEST_HASH）
	 */
	public static Parsed parse(String text) {
		Json root;
		try {
			root = Json.parse(text);
		}
		catch (IllegalArgumentException e) {
			throw new ProxyException("E_MANIFEST_VERSION", "manifest is not valid JSON: " +
				e.getMessage(), 1);
		}
		String format = root.stringOr("format", null);
		if (!FORMAT.equals(format)) {
			throw new ProxyException("E_MANIFEST_VERSION",
				"unknown manifest format: " + format + " (expected " + FORMAT + ")", 2);
		}
		String declared = root.stringOr("sha256", null);
		String actual = recomputeHash(root);
		if (declared == null || !declared.equals(actual)) {
			throw new ProxyException("E_MANIFEST_HASH",
				"manifest sha256 mismatch: declared=" + declared + " computed=" + actual, 1);
		}
		Json gen = root.get("generator");
		Json src = root.get("source");
		if (gen == null || src == null || root.get("entries") == null) {
			throw new ProxyException("E_MANIFEST_VERSION", "manifest is missing generator/source/entries",
				2);
		}
		List<Surface.Type> entries = new ArrayList<>();
		for (Json e : root.listOr("entries")) {
			entries.add(parseType(e));
		}
		return new Parsed(src.stringOr("kind", null), src.stringOr("apiSet", null),
				src.stringOr("frozenAt", null), gen.stringOr("jdk", null), declared, entries);
	}

	private static String recomputeHash(Json root) {
		Json copy = Json.obj();
		for (Map.Entry<String, Json> e : root.object().entrySet()) {
			if (!"sha256".equals(e.getKey())) {
				copy.put(e.getKey(), e.getValue());
			}
		}
		return sha256Hex(copy.write());
	}

	private static Surface.Type parseType(Json e) {
		List<Surface.Member> members = new ArrayList<>();
		for (Json m : e.listOr("members")) {
			members.add(parseMember(m));
		}
		List<Surface.Annotation> anns = new ArrayList<>();
		for (Json a : e.listOr("annotations")) {
			anns.add(parseAnnotation(a));
		}
		return new Surface.Type(e.stringOr("fqn", null), e.stringOr("kind", null),
				e.stringsOr("modifiers"), e.stringOr("signature", null), e.stringOr("super", null),
				e.stringsOr("interfaces"), anns, members, e.stringOr("outer", null), null);
	}

	private static Surface.Annotation parseAnnotation(Json a) {
		List<Surface.Element> els = new ArrayList<>();
		for (Json el : a.listOr("elements")) {
			els.add(new Surface.Element(el.stringOr("name", null), parseValue(el.get("value"))));
		}
		return new Surface.Annotation(a.stringOr("type", null), els);
	}

	private static Surface.Member parseMember(Json m) {
		String kind = m.stringOr("kind", null);
		List<Surface.Annotation> anns = new ArrayList<>();
		for (Json a : m.listOr("annotations")) {
			anns.add(parseAnnotation(a));
		}
		return new Surface.Member(Surface.MemberKind.valueOf(kind.toUpperCase(java.util.Locale.ROOT)),
				m.stringOr("name", null), m.stringOr("descriptor", null),
				m.stringOr("signature", null), m.stringsOr("modifiers"), m.stringsOr("throws"), anns,
				m.stringsOr("parameters"), m.booleanOr("default", false), m.booleanOr("bridge", false),
				m.booleanOr("synthetic", false), m.stringOr("constant", null));
	}

	private static Surface.Value parseValue(Json v) {
		if (v == null || v.kind() == Json.Kind.NULL) {
			return new Surface.Value("string", "", List.of());
		}
		List<Surface.Value> items = new ArrayList<>();
		for (Json c : v.listOr("items")) {
			items.add(parseValue(c));
		}
		return new Surface.Value(v.stringOr("kind", "string"), v.stringOr("text", null), items);
	}

	// ---------------------------------------------------------------- 投影

	/**
	 * 期望侧的 super 投影（Mode B）：把清单记录的父类换成计划里的 base。
	 *
	 * <p>清单冻结的是"存量手写壳的父类"；外壳切 Mode B 后父类变成 Base，但 46 个声明成员
	 * 逐字不变。类级泛型 {@code Signature} 里也编码了父类，M0 不做签名重写，因此带
	 * {@code signature} 的类遇到投影时失败关闭，而不是产出一条看得见却改不动的漂移。
	 *
	 * @param t 期望侧类型
	 * @param superName 计划登记的 base（FQN）
	 * @return 只改 {@code super} 的副本
	 */
	public static Surface.Type projectSuper(Surface.Type t, String superName) {
		if (t.signature != null && !superName.equals(t.superName)) {
			throw new ProxyException("E_PLAN_INCOMPLETE",
				"class signature cannot be super-projected; Mode B needs a non-generic class: " +
					t.fqn,
				2);
		}
		return new Surface.Type(t.fqn, t.kind, t.modifiers, t.signature, superName, t.interfaces,
			t.annotations, t.members, t.outer, t.internalName);
	}

	// ---------------------------------------------------------------- 比较

	/**
	 * 结构化比较两份声明面，返回人类可读的差异（空表＝一致）。
	 * 用于 {@code --verify-classes} 的 {@code E_SIGNATURE_DRIFT} 诊断。
	 */
	public static List<String> diff(List<Surface.Type> expected, List<Surface.Type> actual) {
		Map<String, Surface.Type> left = index(expected);
		Map<String, Surface.Type> right = index(actual);
		List<String> out = new ArrayList<>();
		Set<String> all = new LinkedHashSet<>();
		all.addAll(left.keySet());
		all.addAll(right.keySet());
		for (String fqn : new TreeMap<>(toMap(all)).keySet()) {
			Surface.Type a = left.get(fqn);
			Surface.Type b = right.get(fqn);
			if (a == null) {
				out.add("class only in bytecode: " + fqn);
				continue;
			}
			if (b == null) {
				out.add("class only in manifest: " + fqn);
				continue;
			}
			if (!typeJson(a).write().equals(typeJson(b).write())) {
				out.add("class differs: " + fqn);
				Map<String, String> ma = memberTexts(a);
				Map<String, String> mb = memberTexts(b);
				Set<String> keys = new LinkedHashSet<>();
				keys.addAll(ma.keySet());
				keys.addAll(mb.keySet());
				for (String k : new java.util.TreeSet<>(keys)) {
					String x = ma.get(k);
					String y = mb.get(k);
					if (x == null) {
						out.add("  member only in bytecode: " + fqn + " " + k);
					}
					else if (y == null) {
						out.add("  member only in manifest: " + fqn + " " + k);
					}
					else if (!x.equals(y)) {
						out.add("  member differs: " + fqn + " " + k);
					}
				}
			}
		}
		return out;
	}

	private static Map<String, Boolean> toMap(Set<String> keys) {
		Map<String, Boolean> m = new LinkedHashMap<>();
		for (String k : keys) {
			m.put(k, Boolean.TRUE);
		}
		return m;
	}

	private static Map<String, Surface.Type> index(List<Surface.Type> types) {
		Map<String, Surface.Type> m = new LinkedHashMap<>();
		for (Surface.Type t : types) {
			m.put(t.fqn, t);
		}
		return m;
	}

	private static Map<String, String> memberTexts(Surface.Type t) {
		Map<String, String> m = new LinkedHashMap<>();
		for (Surface.Member mem : t.members) {
			Json o = memberJson(mem);
			m.put(mem.key(), o.write());
		}
		return m;
	}
}

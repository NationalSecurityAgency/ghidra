package plan;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import model.Json;
import model.ProxyException;
import model.Surface;

/**
 * 迁移计划 {@code ghidra.proxy.plan/1} 与类型表 {@code ghidra.proxy.typemap/1} 的读取与校验。
 *
 * <p>失败关闭：{@code proxy} 类成员的每个方法都必须在计划里有 {@code route}；计划里出现清单
 * 没有的成员＝孤儿条目，一律 {@code E_PLAN_INCOMPLETE}（不走"跳过并继续"）。
 *
 * <p>构造器是清单之外的声明面（清单只收 public/protected），因此单独用类条目的
 * {@code constructors} 数组登记：{@code access} 决定可见性，{@code route} 决定生成体。
 */
public final class Plan {

	public static final String PLAN_FORMAT = "ghidra.proxy.plan/1";
	public static final String TYPEMAP_FORMAT = "ghidra.proxy.typemap/1";

	public static final String ROUTE_WIRE = "wire";
	public static final String ROUTE_UNSUPPORTED = "unsupported";
	public static final String ROUTE_DELEGATE = "delegate";

	public static final String ACCESS_PACKAGE = "package";
	public static final String ACCESS_PUBLIC = "public";
	public static final String ACCESS_PROTECTED = "protected";

	/** 构造器计划：访问级别 + 生成体路由 + 参数名。 */
	public record CtorPlan(String descriptor, String access, String route,
			List<String> parameters) {
	}

	/** 一个类的迁移模式。 */
	public record ClassPlan(String fqn, String mode, String base, String helper, String handle,
			List<String> backends, String terminal, List<CtorPlan> constructors) {
	}

	/** 成员级路由。 */
	public record MemberRoute(String owner, String method, String descriptor, String route) {
		public String key() {
			return owner + "#" + method + descriptor;
		}
	}

	/**
	 * 壳必须声明、但清单不收录的包可见成员（测试钩子等）。Base 侧对应
	 * {@code <name>Body}，壳只做一次转交。
	 */
	public record PackageMember(String owner, String name, String descriptor, boolean isStatic) {
		public String key() {
			return owner + "#" + name + descriptor;
		}
	}

	private final List<ClassPlan> classes;
	private final List<MemberRoute> members;
	private final List<PackageMember> packageMembers;
	private final Map<String, String> javaTypes;

	private Plan(List<ClassPlan> classes, List<MemberRoute> members,
			List<PackageMember> packageMembers, Map<String, String> javaTypes) {
		this.classes = List.copyOf(classes);
		this.members = List.copyOf(members);
		this.packageMembers = List.copyOf(packageMembers);
		this.javaTypes = Map.copyOf(javaTypes);
	}

	public List<ClassPlan> classes() {
		return classes;
	}

	public List<MemberRoute> members() {
		return members;
	}

	/** 某个壳类必须声明的包可见成员；无则空表。 */
	public List<PackageMember> packageMembers(String fqn) {
		List<PackageMember> out = new ArrayList<>();
		for (PackageMember pm : packageMembers) {
			if (pm.owner().equals(fqn)) {
				out.add(pm);
			}
		}
		return out;
	}

	public ClassPlan classPlan(String fqn) {
		for (ClassPlan c : classes) {
			if (c.fqn().equals(fqn)) {
				return c;
			}
		}
		return null;
	}

	/** 生成类的方法路由；构造器走类条目的 {@code constructors}，不在这里找。 */
	public String route(String owner, String method, String descriptor) {
		for (MemberRoute r : members) {
			if (r.owner().equals(owner) && r.method().equals(method) &&
				r.descriptor().equals(descriptor)) {
				return r.route();
			}
		}
		return null;
	}

	/** 描述符里的原始类类型→Java 源写法；缺项即 {@code E_TYPE_UNMAPPED}。 */
	public String javaType(String descriptor) {
		String t = javaTypes.get(descriptor);
		if (t == null) {
			throw new ProxyException("E_TYPE_UNMAPPED",
				"type-map has no Java spelling for descriptor " + descriptor, 2);
		}
		return t;
	}

	public boolean hasJavaType(String descriptor) {
		return javaTypes.containsKey(descriptor);
	}

	// ---------------------------------------------------------------- 解析

	/**
	 * 读计划与类型表，并做完整性校验。
	 *
	 * @param planText 计划文本
	 * @param typeMapText 类型表文本
	 * @param manifestEntries 清单声明面（校验目标）
	 * @param fullScan 目标类与 base 的全量字节码（含包可见成员）；{@code null} 表示本次没有
	 *            字节码可查，此时包可见构造器无法校验，按 {@code E_PLAN_INCOMPLETE} 失败
	 */
	public static Plan parse(String planText, String typeMapText,
			List<Surface.Type> manifestEntries, Map<String, Surface.Type> fullScan) {
		Json root = json(planText, "plan");
		String format = root.stringOr("format", null);
		if (!PLAN_FORMAT.equals(format)) {
			throw new ProxyException("E_PLAN_FORMAT",
				"unknown plan format: " + format + " (expected " + PLAN_FORMAT + ")", 2);
		}
		List<ClassPlan> classes = new ArrayList<>();
		for (Json c : root.listOr("classes")) {
			String fqn = c.stringOr("fqn", null);
			String mode = c.stringOr("mode", "conform");
			List<String> backends = c.stringsOr("backends");
			List<CtorPlan> ctors = new ArrayList<>();
			for (Json ctor : c.listOr("constructors")) {
				ctors.add(new CtorPlan(ctor.stringOr("descriptor", null),
					ctor.stringOr("access", ACCESS_PACKAGE), ctor.stringOr("route", ROUTE_DELEGATE),
					ctor.stringsOr("parameters")));
			}
			classes.add(new ClassPlan(fqn, mode, c.stringOr("base", null),
				c.stringOr("helper", "MemoryProxy"), c.stringOr("handle", "long"),
				backends.isEmpty() ? List.of("java") : backends, c.stringOr("terminal", null),
				ctors));
		}
		List<MemberRoute> members = new ArrayList<>();
		for (Json m : root.listOr("members")) {
			members.add(new MemberRoute(m.stringOr("class", null), m.stringOr("method", null),
				m.stringOr("descriptor", null), m.stringOr("route", null)));
		}
		List<PackageMember> packageMembers = new ArrayList<>();
		for (Json pm : root.listOr("packageMembers")) {
			packageMembers.add(new PackageMember(pm.stringOr("class", null),
				pm.stringOr("name", null), pm.stringOr("descriptor", null),
				pm.booleanOr("static", false)));
		}

		Json tm = json(typeMapText, "type-map");
		String tmFormat = tm.stringOr("format", null);
		if (!TYPEMAP_FORMAT.equals(tmFormat)) {
			throw new ProxyException("E_TYPEMAP_FORMAT",
				"unknown type-map format: " + tmFormat + " (expected " + TYPEMAP_FORMAT + ")", 2);
		}
		Map<String, String> javaTypes = new LinkedHashMap<>();
		Json javaNode = tm.get("java");
		if (javaNode != null) {
			for (Map.Entry<String, Json> e : javaNode.object().entrySet()) {
				javaTypes.put(e.getKey(), e.getValue().asString());
			}
		}
		Plan plan = new Plan(classes, members, packageMembers, javaTypes);
		plan.validate(manifestEntries, fullScan);
		return plan;
	}

	private static Json json(String text, String what) {
		try {
			return Json.parse(text);
		}
		catch (IllegalArgumentException e) {
			throw new ProxyException("E_PLAN_FORMAT",
				what + " is not valid JSON: " + e.getMessage(), 2);
		}
	}

	/** 完整性校验：路由齐全且无孤儿；proxy 类必须有 base（Mode B）；构造器自洽。 */
	private void validate(List<Surface.Type> manifestEntries,
			Map<String, Surface.Type> fullScan) {
		Map<String, Surface.Type> byFqn = new LinkedHashMap<>();
		for (Surface.Type t : manifestEntries) {
			byFqn.put(t.fqn, t);
		}
		for (ClassPlan c : classes) {
			if (!"proxy".equals(c.mode())) {
				continue;
			}
			Surface.Type t = byFqn.get(c.fqn());
			if (t == null) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"plan targets a class that is not in the manifest: " + c.fqn(), 2);
			}
			if (c.base() == null) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"proxy class " + c.fqn() + " has no base class (Mode B requires one)", 2);
			}
			for (Surface.Member m : t.members) {
				if (m.kind == Surface.MemberKind.NESTED &&
					(!"class".equals(nestedKind(byFqn, m)))) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"nested " + m.name + " of " + c.fqn() + " is not a plain class; M0 does not " +
							"generate interfaces/enums/records",
						2);
				}
				if (m.kind != Surface.MemberKind.METHOD || m.bridge || m.synthetic) {
					continue;
				}
				String route = route(c.fqn(), m.name, m.descriptor);
				if (route == null) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"no route for " + c.fqn() + "#" + m.name + m.descriptor, 2);
				}
				if (!ROUTE_WIRE.equals(route) && !ROUTE_UNSUPPORTED.equals(route)) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"unknown route '" + route + "' for " + c.fqn() + "#" + m.name +
							m.descriptor,
						2);
				}
			}
			validateConstructors(c, t, fullScan);
		}
		// 包成员：必须挂在 proxy 类上、不得与清单成员重名、Base 必须有包可见的 *Body。
		for (PackageMember pm : packageMembers) {
			ClassPlan owner = null;
			for (ClassPlan c : classes) {
				if (c.fqn().equals(pm.owner())) {
					owner = c;
					break;
				}
			}
			if (owner == null || !"proxy".equals(owner.mode())) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"package member owner is not a proxy class: " + pm.owner(), 2);
			}
			Surface.Type t = byFqn.get(pm.owner());
			for (Surface.Member m : t.members) {
				if (m.kind == Surface.MemberKind.METHOD && m.name.equals(pm.name()) &&
					m.descriptor.equals(pm.descriptor())) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"package member is already a manifest member: " + pm.key(), 2);
				}
			}
			Surface.Type base = fullScan == null ? null : fullScan.get(owner.base());
			if (base == null) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"package member " + pm.key() + " cannot be checked: base " + owner.base() +
						" is not in the bytecode",
					2);
			}
			String body = pm.name() + "Body";
			Surface.Member found = null;
			for (Surface.Member m : base.members) {
				if (m.kind == Surface.MemberKind.METHOD && m.name.equals(body) &&
					m.descriptor.equals(pm.descriptor())) {
					found = m;
					break;
				}
			}
			if (found == null) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"base " + owner.base() + " has no " + body + pm.descriptor(), 2);
			}
			if (found.modifiers.contains("public") || found.modifiers.contains("protected") ||
				found.modifiers.contains("private")) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"base " + body + pm.descriptor() + " must be package-visible", 2);
			}
			if (found.modifiers.contains("static") != pm.isStatic()) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"base " + body + pm.descriptor() + " static flag does not match the plan", 2);
			}
		}
		// 孤儿条目：计划里有、清单里没有 → 视为过期，直接失败（与 exceptions stale 同口径）。
		for (MemberRoute r : members) {
			Surface.Type t = byFqn.get(r.owner());
			if (t == null) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"route targets a class that is not in the manifest: " + r.owner(), 2);
			}
			boolean found = false;
			for (Surface.Member m : t.members) {
				if (m.name.equals(r.method()) && m.descriptor.equals(r.descriptor())) {
					found = true;
					break;
				}
			}
			if (!found) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"route is stale: " + r.owner() + "#" + r.method() + r.descriptor(), 2);
			}
		}
	}

	/**
	 * 构造器校验（失败关闭）。
	 *
	 * <p>包可见构造器不进清单，因此必须能在全量字节码里找到同描述符、同访问级别的声明；
	 * {@code delegate} 还要求 base 有同描述符的包可见构造器（base 尚未编译时跳过该条，由
	 * 编译期兜底）。{@code wire} 只收单一 handle 参数。
	 */
	private void validateConstructors(ClassPlan c, Surface.Type t,
			Map<String, Surface.Type> fullScan) {
		Set<String> seen = new HashSet<>();
		for (CtorPlan ctor : c.constructors()) {
			String d = ctor.descriptor();
			List<String> params;
			try {
				if (d == null || !d.startsWith("(") || !d.endsWith(")V")) {
					throw new IllegalArgumentException("not a constructor descriptor");
				}
				params = parameterDescriptors(d);
			}
			catch (RuntimeException e) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"constructor of " + c.fqn() + " has a bad descriptor: " + d, 2);
			}
			if (!seen.add(d)) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"constructor appears twice in the plan: " + c.fqn() + "#<init>" + d, 2);
			}
			String access = ctor.access();
			if (!ACCESS_PACKAGE.equals(access) && !ACCESS_PUBLIC.equals(access) &&
				!ACCESS_PROTECTED.equals(access)) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"unknown constructor access '" + access + "' for " + c.fqn() + "#<init>" + d, 2);
			}
			String route = ctor.route();
			if (!ROUTE_DELEGATE.equals(route) && !ROUTE_WIRE.equals(route) &&
				!ROUTE_UNSUPPORTED.equals(route)) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"unknown constructor route '" + route + "' for " + c.fqn() + "#<init>" + d, 2);
			}
			if (ctor.parameters().size() > params.size()) {
				throw new ProxyException("E_PLAN_INCOMPLETE",
					"constructor " + c.fqn() + "#<init>" + d + " names " + ctor.parameters().size() +
						" parameters but declares " + params.size(),
					2);
			}
			Surface.Member declared = findConstructor(t, d);
			if (ACCESS_PACKAGE.equals(access)) {
				if (declared != null) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"constructor " + c.fqn() + "#<init>" + d +
							" is declared public/protected in the manifest, not package-visible",
						2);
				}
				if (fullScan == null) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"package constructor " + c.fqn() + "#<init>" + d +
							" needs the class bytecode; pass --classes",
						2);
				}
				Surface.Type scanned = fullScan.get(c.fqn());
				Surface.Member actual = scanned == null ? null : findConstructor(scanned, d);
				if (actual == null) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"no constructor " + c.fqn() + "#<init>" + d + " in the scanned bytecode", 2);
				}
				if (actual.isPublicOrProtected()) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"constructor " + c.fqn() + "#<init>" + d +
							" is not package-visible in the scanned bytecode",
						2);
				}
				if (!ROUTE_DELEGATE.equals(route)) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"package constructor " + c.fqn() + "#<init>" + d +
							" must use route 'delegate' to keep its call sites compiling",
						2);
				}
			}
			else {
				if (declared == null) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"no " + access + " constructor " + c.fqn() + "#<init>" + d +
							" in the manifest",
						2);
				}
				if (!declared.modifiers.contains(access)) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"constructor " + c.fqn() + "#<init>" + d + " is " +
							declared.modifiers + " in the manifest, plan says " + access,
						2);
				}
				if (ROUTE_WIRE.equals(route)) {
					if (params.size() != 1) {
						throw new ProxyException("E_PLAN_INCOMPLETE",
							"wire constructor " + c.fqn() + "#<init>" + d +
								" must take exactly one handle parameter",
							2);
					}
					String handle = simpleName(c.handle());
					String paramType = hasJavaType(params.get(0))
							? simpleName(javaType(params.get(0)))
							: null;
					if (!handle.equals(paramType)) {
						throw new ProxyException("E_PLAN_INCOMPLETE",
							"wire constructor " + c.fqn() + "#<init>" + d +
								" takes " + params.get(0) + " but the class handle is " + c.handle(),
							2);
					}
				}
			}
			if (ROUTE_DELEGATE.equals(route)) {
				if (ctor.parameters().size() != params.size()) {
					throw new ProxyException("E_PLAN_INCOMPLETE",
						"delegate constructor " + c.fqn() + "#<init>" + d + " names " +
							ctor.parameters().size() + " parameters but declares " + params.size(),
						2);
				}
				Surface.Type base = fullScan == null ? null : fullScan.get(c.base());
				if (base != null) {
					Surface.Member baseCtor = findConstructor(base, d);
					if (baseCtor == null) {
						throw new ProxyException("E_PLAN_INCOMPLETE",
							"base " + c.base() + " has no constructor " + d +
								" to delegate to",
							2);
					}
					if (baseCtor.isPublicOrProtected()) {
						throw new ProxyException("E_PLAN_INCOMPLETE",
							"base constructor " + c.base() + "#<init>" + d +
								" must be package-visible for a delegate route",
							2);
					}
				}
			}
		}
	}

	private static Surface.Member findConstructor(Surface.Type t, String descriptor) {
		for (Surface.Member m : t.members) {
			if (m.kind == Surface.MemberKind.CONSTRUCTOR && descriptor.equals(m.descriptor)) {
				return m;
			}
		}
		return null;
	}

	/** 方法/构造器描述符的参数表（原样描述符，数组保留 {@code [}）。 */
	static List<String> parameterDescriptors(String descriptor) {
		List<String> out = new ArrayList<>();
		int i = 1;
		while (descriptor.charAt(i) != ')') {
			int start = i;
			while (descriptor.charAt(i) == '[') {
				i++;
			}
			if (descriptor.charAt(i) == 'L') {
				int semi = descriptor.indexOf(';', i);
				if (semi < 0) {
					throw new IllegalArgumentException("unterminated class type");
				}
				i = semi + 1;
			}
			else {
				i++;
			}
			out.add(descriptor.substring(start, i));
		}
		return out;
	}

	private static String simpleName(String javaName) {
		if (javaName == null) {
			return "";
		}
		int dot = javaName.lastIndexOf('.');
		return dot < 0 ? javaName : javaName.substring(dot + 1);
	}

	private static String nestedKind(Map<String, Surface.Type> byFqn, Surface.Member nested) {
		String fqn = nested.descriptor.substring(1, nested.descriptor.length() - 1)
				.replace('/', '.')
				.replace('$', '.');
		Surface.Type t = byFqn.get(fqn);
		return t == null ? null : t.kind;
	}
}

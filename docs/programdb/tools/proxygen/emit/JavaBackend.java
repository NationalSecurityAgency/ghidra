package emit;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import model.Manifest;
import model.ProxyException;
import model.Surface;
import plan.Plan;

/**
 * Java 壳生成（§4.4 唯一允许的形态）。
 *
 * <p>方法体只有三种：{@code throw new UnsupportedOperationException("T1 proxy not wired: <id>")}、
 * 单条 {@code return <helper>.<method>(handle, args...)}、以及构造器的 {@code super(handle)}。
 * 不生成 if/for/while/switch/三元，也不生成任何 Java 语义分支。
 *
 * <p>模板以常量形式内嵌（M0）；{@code templates} 六元组项取模板内容的 SHA-256，因此后续把模板
 * 外置成文件时，内容不变则生成物字节不变。
 */
public final class JavaBackend implements Backend {

	private static final String T_HEADER =
			"// 生成物，禁止手改。来源：ghidra.proxy.manifest/1 sha256=%s\n";
	private static final String T_SIXTUPLE =
			"// proxygen six-tuple: manifest=%s plan=%s type-map=%s templates=%s " +
				"generator=proxygen/%s jdk=%s\n";
	private static final String T_CONTEXT = "// class=%s mode=%s base=%s helper=%s\n";
	private static final String T_UNSUPPORTED =
			"throw new UnsupportedOperationException(\"T1 proxy not wired: %s\");";
	private static final String T_WIRE = "return %s.%s(%s);";
	private static final String T_WIRE_VOID = "%s.%s(%s);";
	private static final String T_SUPER = "super(%s);";

	public static final String TEMPLATES = T_HEADER + T_SIXTUPLE + T_CONTEXT + T_UNSUPPORTED +
		T_WIRE + T_WIRE_VOID + T_SUPER;

	@Override
	public String id() {
		return JAVA;
	}

	@Override
	public Map<String, String> emit(Inputs in) {
		Map<String, String> out = new TreeMap<>();
		for (Plan.ClassPlan cp : in.plan().classes()) {
			if (!"proxy".equals(cp.mode())) {
				continue;
			}
			Surface.Type t = find(in.entries(), cp.fqn());
			out.put(t.fqn.replace('.', '/') + ".java", file(in, cp, t));
		}
		return out;
	}

	private static Surface.Type find(List<Surface.Type> entries, String fqn) {
		for (Surface.Type t : entries) {
			if (t.fqn.equals(fqn)) {
				return t;
			}
		}
		throw new ProxyException("E_PLAN_INCOMPLETE", "class not in manifest: " + fqn, 2);
	}

	private String file(Inputs in, Plan.ClassPlan cp, Surface.Type t) {
		String templates = JavaTypes.templateHash(TEMPLATES);
		StringBuilder sb = new StringBuilder();
		sb.append(String.format(T_HEADER, in.manifestSha()));
		sb.append(String.format(T_SIXTUPLE, in.manifestSha(), in.planSha(), in.typeMapSha(),
			templates, in.generatorVersion(), in.jdk()));
		sb.append(String.format(T_CONTEXT, t.fqn, cp.mode(), cp.base(), cp.helper()));

		String pkg = t.packageName();
		if (!pkg.isEmpty()) {
			sb.append("package ").append(pkg).append(";\n\n");
		}

		List<Surface.Member> members = new ArrayList<>(t.members);
		members.sort(Manifest.MEMBER_ORDER);

		String typeParams = "";
		String baseRef = cp.base();
		List<String> implemented = new ArrayList<>();
		if (t.signature != null) {
			JavaTypes.ClassSig cs = JavaTypes.classSignature(in.plan(), t.signature);
			typeParams = cs.typeParams();
			List<String> names = typeParamNames(typeParams);
			if (!names.isEmpty()) {
				baseRef = baseRef + "<" + String.join(", ", names) + ">";
			}
			for (String i : cs.interfaces()) {
				implemented.add(i);
			}
		}
		else {
			for (String i : t.interfaces) {
				implemented.add(i);
			}
		}
		String ifaces = implemented.isEmpty() ? ""
				: " implements " + String.join(", ", implemented);

		sb.append(javaModifiers(t.modifiers)).append("class ")
				.append(t.simpleName()).append(typeParams.trim())
				.append(" extends ").append(baseRef).append(ifaces).append(" {\n\n");

		for (Surface.Member m : members) {
			if (m.kind == Surface.MemberKind.FIELD) {
				field(sb, in.plan(), m);
			}
		}
		constructors(sb, in, cp, t, members);
		Set<String> overrides = overriddenKeys(in, t);
		for (Surface.Member m : members) {
			switch (m.kind) {
				case FIELD, CONSTRUCTOR -> {
					// 字段与构造器已在上面按固定顺序输出。
				}
				case METHOD -> {
					if (m.bridge || m.synthetic) {
						// javac 会按继承关系重放 bridge/synthetic；清单只用于校验。
						continue;
					}
					method(sb, in, cp, t, m, overrides);
				}
				case NESTED -> nested(sb, in, t, m);
			}
		}
		List<Plan.PackageMember> packageMembers = new ArrayList<>(
			in.plan().packageMembers(t.fqn));
		packageMembers.sort(Comparator.comparing(Plan.PackageMember::name)
				.thenComparing(Plan.PackageMember::descriptor));
		for (Plan.PackageMember pm : packageMembers) {
			packageMember(sb, in.plan(), cp, pm);
		}
		sb.append("}\n");
		return sb.toString();
	}

	/**
	 * 壳必须声明、清单不收录的包可见成员：只做一次转交（静态进 {@code Base.<name>Body}，
	 * 实例走 {@code super.<name>Body}），不带任何语义分支。
	 */
	private void packageMember(StringBuilder sb, Plan plan, Plan.ClassPlan cp,
			Plan.PackageMember pm) {
		List<String> params = JavaTypes.parameterTypes(plan, pm.descriptor());
		String returns = JavaTypes.returnType(plan, pm.descriptor());
		StringBuilder args = new StringBuilder();
		sb.append('\t');
		if (pm.isStatic()) {
			sb.append("static ");
		}
		sb.append(returns).append(' ').append(pm.name()).append('(');
		for (int i = 0; i < params.size(); i++) {
			if (i > 0) {
				sb.append(", ");
				args.append(", ");
			}
			sb.append(params.get(i)).append(" arg").append(i);
			args.append("arg").append(i);
		}
		sb.append(") {\n\t\t");
		String target = pm.isStatic() ? cp.base() : "super";
		if ("void".equals(returns)) {
			sb.append(target).append('.').append(pm.name()).append("Body(").append(args)
					.append(");\n");
		}
		else {
			sb.append("return ").append(target).append('.').append(pm.name()).append("Body(")
					.append(args).append(");\n");
		}
		sb.append("\t}\n\n");
	}

	private static List<String> typeParamNames(String typeParams) {
		List<String> names = new ArrayList<>();
		if (typeParams == null || typeParams.isEmpty()) {
			return names;
		}
		String inner = typeParams.trim();
		inner = inner.substring(1, inner.length() - 1).trim();
		int depth = 0;
		StringBuilder cur = new StringBuilder();
		for (int i = 0; i < inner.length(); i++) {
			char c = inner.charAt(i);
			if (c == '<') {
				depth++;
			}
			if (c == '>') {
				depth--;
			}
			if (c == ',' && depth == 0) {
				names.add(firstWord(cur.toString()));
				cur.setLength(0);
				continue;
			}
			cur.append(c);
		}
		if (cur.length() > 0) {
			names.add(firstWord(cur.toString()));
		}
		return names;
	}

	private static String firstWord(String s) {
		String t = s.trim();
		int i = 0;
		while (i < t.length() && !Character.isWhitespace(t.charAt(i))) {
			i++;
		}
		return t.substring(0, i);
	}

	private void field(StringBuilder sb, Plan plan, Surface.Member m) {
		field(sb, plan, m, "\t");
	}

	private void field(StringBuilder sb, Plan plan, Surface.Member m, String indent) {
		String type = JavaTypes.descriptorType(plan, m.descriptor);
		String modifiers = javaModifiers(m.modifiers);
		sb.append(indent).append(modifiers).append(type).append(' ').append(m.name);
		if (m.constant != null) {
			sb.append(" = ").append(constantLiteral(m.descriptor, m.constant));
		}
		sb.append(";\n\n");
	}

	private static String constantLiteral(String descriptor, String constant) {
		if ("Ljava/lang/String;".equals(descriptor)) {
			return "\"" + constant.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
		}
		if ("C".equals(descriptor)) {
			return "'" + constant.replace("\\", "\\\\").replace("'", "\\'") + "'";
		}
		return constant;
	}

	/**
	 * 构造器：清单声明的 public/protected 构造器与计划里补登的包可见构造器合并后按描述符排序。
	 * 生成体只有三种：{@code super(a, b, ...)}（delegate）、{@code super(handle)}（wire）、
	 * {@code throw}（unsupported）。
	 */
	private void constructors(StringBuilder sb, Inputs in, Plan.ClassPlan cp, Surface.Type t,
			List<Surface.Member> members) {
		Map<String, Surface.Member> declared = new TreeMap<>();
		for (Surface.Member m : members) {
			if (m.kind == Surface.MemberKind.CONSTRUCTOR && !m.bridge && !m.synthetic) {
				declared.put(m.descriptor, m);
			}
		}
		Map<String, Plan.CtorPlan> planned = new TreeMap<>();
		for (Plan.CtorPlan c : cp.constructors()) {
			planned.put(c.descriptor(), c);
		}
		Set<String> all = new TreeSet<>(declared.keySet());
		all.addAll(planned.keySet());
		for (String descriptor : all) {
			Plan.CtorPlan plannedCtor = planned.get(descriptor);
			if (plannedCtor == null) {
				legacyConstructor(sb, in.plan(), t, declared.get(descriptor));
			}
			else {
				constructor(sb, in.plan(), t, plannedCtor, declared.get(descriptor));
			}
		}
	}

	/** 清单声明、计划未单独登记的构造器：沿用 M0 形态（单一参数，{@code super(handle)}）。 */
	private void legacyConstructor(StringBuilder sb, Plan plan, Surface.Type t, Surface.Member m) {
		List<String> params = JavaTypes.parameterTypes(plan, m.descriptor);
		if (params.size() != 1) {
			throw new ProxyException("E_PLAN_INCOMPLETE",
				"proxy constructor must take exactly one handle parameter or be registered in the " +
					"plan's constructors: " + t.fqn + "#<init>" + m.descriptor,
				2);
		}
		String name = paramName(m, 0);
		sb.append("\tpublic ").append(t.simpleName()).append('(').append(params.get(0)).append(' ')
				.append(name).append(") {\n");
		sb.append("\t\t").append(String.format(T_SUPER, name)).append('\n');
		sb.append("\t}\n\n");
	}

	private void constructor(StringBuilder sb, Plan plan, Surface.Type t, Plan.CtorPlan c,
			Surface.Member declared) {
		List<String> params = JavaTypes.parameterTypes(plan, c.descriptor());
		List<String> names = new ArrayList<>();
		for (int i = 0; i < params.size(); i++) {
			String name = i < c.parameters().size() ? c.parameters().get(i) : null;
			names.add(name == null || name.isEmpty() ? "arg" + i : name);
		}
		sb.append('\t');
		if (Plan.ACCESS_PUBLIC.equals(c.access())) {
			sb.append("public ");
		}
		else if (Plan.ACCESS_PROTECTED.equals(c.access())) {
			sb.append("protected ");
		}
		sb.append(t.simpleName()).append('(');
		for (int i = 0; i < params.size(); i++) {
			if (i > 0) {
				sb.append(", ");
			}
			sb.append(params.get(i)).append(' ').append(names.get(i));
		}
		sb.append(')');
		if (declared != null && !declared.throwsTypes.isEmpty()) {
			sb.append(" throws ").append(String.join(", ", declared.throwsTypes));
		}
		sb.append(" {\n");
		if (Plan.ROUTE_DELEGATE.equals(c.route())) {
			sb.append("\t\t").append(String.format(T_SUPER, String.join(", ", names))).append('\n');
		}
		else if (Plan.ROUTE_WIRE.equals(c.route())) {
			sb.append("\t\t").append(String.format(T_SUPER, names.get(0))).append('\n');
		}
		else {
			sb.append("\t\t")
					.append(String.format(T_UNSUPPORTED, t.fqn + "#<init>" + c.descriptor()))
					.append('\n');
		}
		sb.append("\t}\n\n");
	}

	/**
	 * 计算该类真正重写的成员键（{@code name+descriptor}）：只认清单里可达的父类/接口，
	 * 清单外的类型（如 {@code java.lang.Object}/{@code java.lang.Comparable}）不参与。
	 * 只有命中才输出 {@code @Override}，避免给本类新增的 public 方法（如
	 * {@code MemoryBlockDB.getByte(long)}）贴一个编译不过的注解。
	 */
	private static Set<String> overriddenKeys(Inputs in, Surface.Type t) {
		Map<String, Surface.Type> byFqn = new HashMap<>();
		for (Surface.Type e : in.entries()) {
			byFqn.put(e.fqn, e);
		}
		Set<String> keys = new HashSet<>();
		Deque<Surface.Type> queue = new ArrayDeque<>();
		Surface.Type sup = byFqn.get(t.superName);
		while (sup != null) {
			addMethodKeys(keys, sup);
			for (String i : sup.interfaces) {
				Surface.Type it = byFqn.get(i);
				if (it != null) {
					queue.add(it);
				}
			}
			sup = byFqn.get(sup.superName);
		}
		for (String i : t.interfaces) {
			Surface.Type it = byFqn.get(i);
			if (it != null) {
				queue.add(it);
			}
		}
		Set<String> visited = new HashSet<>();
		while (!queue.isEmpty()) {
			Surface.Type it = queue.removeFirst();
			if (!visited.add(it.fqn)) {
				continue;
			}
			addMethodKeys(keys, it);
			for (String i : it.interfaces) {
				Surface.Type parent = byFqn.get(i);
				if (parent != null) {
					queue.add(parent);
				}
			}
			Surface.Type parent = byFqn.get(it.superName);
			if (parent != null) {
				queue.add(parent);
			}
		}
		return keys;
	}

	private static void addMethodKeys(Set<String> keys, Surface.Type t) {
		for (Surface.Member m : t.members) {
			if (m.kind == Surface.MemberKind.METHOD) {
				keys.add(m.name + m.descriptor);
			}
		}
	}

	private void method(StringBuilder sb, Inputs in, Plan.ClassPlan cp, Surface.Type t,
			Surface.Member m, Set<String> overrides) {
		Plan plan = in.plan();
		String typeParams = "";
		List<String> params;
		String returns;
		List<String> thrown = new ArrayList<>(m.throwsTypes);
		if (m.signature != null) {
			JavaTypes.MethodSig sig = JavaTypes.methodSignature(plan, m.signature);
			typeParams = sig.typeParams();
			params = sig.params();
			returns = sig.returns();
			if (!sig.thrown().isEmpty()) {
				thrown = new ArrayList<>(sig.thrown());
			}
		}
		else {
			params = JavaTypes.parameterTypes(plan, m.descriptor);
			returns = JavaTypes.returnType(plan, m.descriptor);
		}

		if (overrides.contains(m.name + m.descriptor)) {
			sb.append("\t@Override\n");
		}
		sb.append('\t');
		String modifiers = javaModifiers(m.modifiers);
		if (!modifiers.isEmpty()) {
			sb.append(modifiers);
		}
		if (!typeParams.isEmpty()) {
			sb.append(typeParams);
		}
		sb.append(returns).append(' ').append(m.name).append('(');
		for (int i = 0; i < params.size(); i++) {
			if (i > 0) {
				sb.append(", ");
			}
			sb.append(params.get(i)).append(' ').append(paramName(m, i));
		}
		sb.append(')');
		if (!thrown.isEmpty()) {
			sb.append(" throws ").append(String.join(", ", thrown));
		}
		if (m.modifiers.contains("abstract")) {
			sb.append(";\n\n");
			return;
		}
		sb.append(" {\n");

		String route = plan.route(t.fqn, m.name, m.descriptor);
		String id = t.fqn + "#" + m.name + m.descriptor;
		if (Plan.ROUTE_WIRE.equals(route)) {
			StringBuilder args = new StringBuilder();
			if (!m.isStatic()) {
				args.append("handle");
			}
			for (int i = 0; i < params.size(); i++) {
				if (args.length() > 0) {
					args.append(", ");
				}
				args.append(paramName(m, i));
			}
			if ("void".equals(returns)) {
				sb.append("\t\t").append(String.format(T_WIRE_VOID, cp.helper(), m.name, args))
						.append('\n');
			}
			else {
				sb.append("\t\t").append(String.format(T_WIRE, cp.helper(), m.name, args))
						.append('\n');
			}
		}
		else {
			sb.append("\t\t").append(String.format(T_UNSUPPORTED, id)).append('\n');
		}
		sb.append("\t}\n\n");
	}

	private void nested(StringBuilder sb, Inputs in, Surface.Type owner, Surface.Member m) {
		String fqn = m.descriptor.substring(1, m.descriptor.length() - 1).replace('/', '.')
				.replace('$', '.');
		Surface.Type t = null;
		for (Surface.Type candidate : in.entries()) {
			if (candidate.fqn.equals(fqn)) {
				t = candidate;
				break;
			}
		}
		if (t == null) {
			throw new ProxyException("E_PLAN_INCOMPLETE",
				"nested type is not in the manifest: " + fqn, 2);
		}
		sb.append("\tpublic static final class ").append(t.simpleName()).append(" {\n\n");
		List<Surface.Member> members = new ArrayList<>(t.members);
		members.sort(Manifest.MEMBER_ORDER);
		for (Surface.Member mem : members) {
			if (mem.bridge || mem.synthetic) {
				continue;
			}
			switch (mem.kind) {
				case FIELD -> field(sb, in.plan(), mem, "\t\t");
				case CONSTRUCTOR, METHOD -> unsupportedNestedMember(sb, in.plan(), t, mem);
				case NESTED -> throw new ProxyException("E_PLAN_INCOMPLETE",
					"nested type " + fqn + " has a nested member; M0 supports one level", 2);
			}
		}
		sb.append("\t}\n\n");
	}

	/** 嵌套类型的成员同样只允许"显式失败"一种方法体（M0 不生成嵌套的 wire）。 */
	private void unsupportedNestedMember(StringBuilder sb, Plan plan, Surface.Type owner,
			Surface.Member m) {
		String id = owner.fqn + "#" + m.name + m.descriptor;
		if (m.kind == Surface.MemberKind.CONSTRUCTOR) {
			List<String> params = JavaTypes.parameterTypes(plan, m.descriptor);
			sb.append("\t\tpublic ").append(owner.simpleName()).append('(');
			for (int i = 0; i < params.size(); i++) {
				if (i > 0) {
					sb.append(", ");
				}
				sb.append(params.get(i)).append(' ').append(paramName(m, i));
			}
			sb.append(") {\n\t\t\t").append(String.format(T_UNSUPPORTED, id)).append('\n');
			sb.append("\t\t}\n\n");
			return;
		}
		List<String> params = JavaTypes.parameterTypes(plan, m.descriptor);
		String returns = JavaTypes.returnType(plan, m.descriptor);
		String modifiers = javaModifiers(m.modifiers);
		if (m.modifiers.contains("abstract")) {
			// 抽象方法无方法体：在 final 嵌套类里无法落地，按失败关闭处理。
			throw new ProxyException("E_PLAN_INCOMPLETE",
				"nested type " + owner.fqn + " has an abstract member: " + id, 2);
		}
		sb.append("\t\t").append(modifiers).append(returns).append(' ').append(m.name).append('(');
		for (int i = 0; i < params.size(); i++) {
			if (i > 0) {
				sb.append(", ");
			}
			sb.append(params.get(i)).append(' ').append(paramName(m, i));
		}
		sb.append(')');
		if (!m.throwsTypes.isEmpty()) {
			sb.append(" throws ").append(String.join(", ", m.throwsTypes));
		}
		sb.append(" {\n\t\t\t").append(String.format(T_UNSUPPORTED, id)).append('\n');
		sb.append("\t\t}\n\n");
	}

	private static String paramName(Surface.Member m, int index) {
		if (index < m.parameters.size()) {
			String n = m.parameters.get(index);
			if (n != null && !n.isEmpty()) {
				return n;
			}
		}
		return "arg" + index;
	}

	private static String javaModifiers(List<String> modifiers) {
		List<String> keep = new ArrayList<>();
		for (String m : modifiers) {
			switch (m) {
				case "public", "protected", "static", "final", "abstract", "synchronized" -> keep.add(m);
				default -> {
					// 其余修饰符（synthetic/bridge/transient/volatile/native/strict）不进入源码。
				}
			}
		}
		return keep.isEmpty() ? "" : String.join(" ", keep) + " ";
	}
}

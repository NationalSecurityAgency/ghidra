package verify;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import model.Json;
import model.Manifest;
import model.ProxyException;
import model.Surface;

/**
 * 已批 delta（{@code docs/programdb/proxy/t1-delta.json}）对 {@code --verify-classes} 的叠加层。
 *
 * <p>口径（R0/R3）：declared 面 == 基线清单 + 已批 delta。delta 由源码声明差产生，只有
 * 类名/成员名，没有 JVM 描述符，因此这里按 <b>FQN + 成员名</b> 放行；成员签名仍由基线清单
 * 逐字校验，放行的只是"基线之外、已登记处置"的那部分。放行项必须真的存在于字节码里，
 * 否则 {@code E_DELTA_STALE}（exit 1）——delta 不能当"免死金牌"。
 *
 * <p>新类按整类放行（其成员不做基线比对）；嵌套新类同时放行外层的 NESTED 成员。
 */
public final class Delta {

	public static final String FORMAT = "ghidra.proxy.delta/1";

	/** 新增类（顶层与嵌套都含，FQN 形式 pkg.Outer$Inner）。 */
	private final Set<String> newClasses;
	/** 已批新增成员：owner FQN → 成员名集合。 */
	private final Map<String, Set<String>> approved;
	/** 需要在字节码里确认存在的成员：{owner, name}。 */
	private final List<String[]> declared;
	/** 不在本次清单包范围内的 delta 条目数（只做记录，不参与校验）。 */
	private final int outOfScope;

	private Delta(Set<String> newClasses, Map<String, Set<String>> approved,
			List<String[]> declared, int outOfScope) {
		this.newClasses = newClasses;
		this.approved = approved;
		this.declared = declared;
		this.outOfScope = outOfScope;
	}

	public int outOfScope() {
		return outOfScope;
	}

	public int approvedClasses() {
		return newClasses.size();
	}

	public int approvedMembers() {
		return declared.size();
	}

	public static Delta parse(String text, List<Surface.Type> manifest) {
		Json root;
		try {
			root = Json.parse(text);
		}
		catch (IllegalArgumentException e) {
			throw new ProxyException("E_DELTA_FORMAT",
				"delta is not valid JSON: " + e.getMessage(), 2);
		}
		String format = root.stringOr("format", null);
		if (!FORMAT.equals(format)) {
			throw new ProxyException("E_DELTA_FORMAT",
				"unknown delta format: " + format + " (expected " + FORMAT + ")", 2);
		}
		Json api = root.get("apiDelta");
		if (api == null) {
			throw new ProxyException("E_DELTA_FORMAT", "delta has no apiDelta object", 2);
		}
		// t1-delta 覆盖整个 T1 面；本次校验只看清单的包（apiSet 的作用域）。
		Set<String> scope = new TreeSet<>();
		for (Surface.Type t : manifest) {
			scope.add(pkgOf(t.fqn));
		}
		Set<String> classes = new LinkedHashSet<>();
		Map<String, Set<String>> approved = new TreeMap<>();
		List<String[]> declared = new ArrayList<>();
		int outOfScope = 0;
		for (Json e : api.listOr("entries")) {
			String cls = e.stringOr("class", null);
			String member = e.stringOr("member", null);
			String origin = e.stringOr("origin", null);
			if (cls == null || member == null || origin == null) {
				throw new ProxyException("E_DELTA_FORMAT",
					"delta entry needs class, member and origin", 2);
			}
			// delta 用 JVM 风格 Outer$Inner，字节码模型的 FQN 用 . 分隔；包名要按 $ 形式取，
			// 否则嵌套类会被误判成"包名里多了一层"。
			String pkg = pkgOf(cls);
			cls = cls.replace('$', '.');
			String nestedOf = e.stringOr("nestedOf", null);
			if (nestedOf != null) {
				nestedOf = nestedOf.replace('$', '.');
			}
			if (!scope.contains(pkg)) {
				outOfScope++;
				continue;
			}
			if (e.booleanOr("stale", false)) {
				throw new ProxyException("E_DELTA_STALE",
					"delta entry is marked stale: " + cls + "#" + member, 1);
			}
			if ("new-class".equals(origin)) {
				classes.add(cls);
				if (nestedOf != null) {
					// 嵌套新类：外层声明一个 NESTED 成员（名字是最后一个 . 之后的部分）
					String simple = cls.substring(cls.lastIndexOf('.') + 1);
					approved.computeIfAbsent(nestedOf, k -> new TreeSet<>()).add(simple);
				}
			}
			else if ("added-member".equals(origin)) {
				approved.computeIfAbsent(cls, k -> new TreeSet<>()).add(member);
				declared.add(new String[] { cls, member });
			}
			else {
				throw new ProxyException("E_DELTA_FORMAT",
					"unknown delta origin '" + origin + "' for " + cls + "#" + member, 2);
			}
		}
		if (classes.isEmpty() && declared.isEmpty()) {
			throw new ProxyException("E_DELTA_FORMAT",
				"delta has no approved entries for this manifest's packages (" + scope + ")", 2);
		}
		return new Delta(classes, approved, declared, outOfScope);
	}

	private static String pkgOf(String fqn) {
		int dot = fqn.lastIndexOf('.');
		return dot < 0 ? "" : fqn.substring(0, dot);
	}

	/** 放行项必须在当前字节码里真实存在，否则就是过期 delta。 */
	public List<String> stale(List<Surface.Type> actual) {
		Map<String, Surface.Type> byFqn = new LinkedHashMap<>();
		for (Surface.Type t : actual) {
			byFqn.put(t.fqn, t);
		}
		List<String> out = new ArrayList<>();
		for (String fqn : newClasses) {
			if (!byFqn.containsKey(fqn)) {
				out.add("delta class not in bytecode: " + fqn);
			}
		}
		for (String[] d : declared) {
			Surface.Type t = byFqn.get(d[0]);
			if (t == null) {
				out.add("delta member owner not in bytecode: " + d[0] + "#" + d[1]);
				continue;
			}
			boolean found = false;
			for (Surface.Member m : t.members) {
				if (m.name.equals(d[1])) {
					found = true;
					break;
				}
			}
			if (!found) {
				out.add("delta member not in bytecode: " + d[0] + "#" + d[1]);
			}
		}
		return out;
	}

	/** 基线清单侧：去掉已批新增的整类，避免误报 "class only in manifest"。 */
	public List<Surface.Type> overlayExpected(List<Surface.Type> expected) {
		List<Surface.Type> out = new ArrayList<>();
		for (Surface.Type t : expected) {
			if (!newClasses.contains(t.fqn)) {
				out.add(t);
			}
		}
		return out;
	}

	/** 字节码侧：去掉已批新增的整类，再去掉"已批新增成员"里那些基线没有的成员。 */
	public List<Surface.Type> overlayActual(List<Surface.Type> actual,
			List<Surface.Type> expected) {
		Map<String, Set<String>> baselineKeys = new LinkedHashMap<>();
		for (Surface.Type t : expected) {
			Set<String> keys = new LinkedHashSet<>();
			for (Surface.Member m : t.members) {
				keys.add(m.key());
			}
			baselineKeys.put(t.fqn, keys);
		}
		List<Surface.Type> out = new ArrayList<>();
		for (Surface.Type t : actual) {
			if (newClasses.contains(t.fqn)) {
				continue;
			}
			Set<String> names = approved.get(t.fqn);
			if (names == null || names.isEmpty()) {
				out.add(t);
				continue;
			}
			List<Surface.Member> kept = new ArrayList<>();
			for (Surface.Member m : t.members) {
				boolean approvedAndExtra = names.contains(m.name) &&
					!baselineKeys.getOrDefault(t.fqn, Set.of()).contains(m.key());
				if (!approvedAndExtra) {
					kept.add(m);
				}
			}
			if (kept.size() == t.members.size()) {
				out.add(t);
				continue;
			}
			out.add(new Surface.Type(t.fqn, t.kind, t.modifiers, t.signature, t.superName,
				t.interfaces, t.annotations, kept, t.outer, t.internalName));
		}
		return out;
	}

	/** 叠加后比对；返回空表即"基线 + 已批 delta"完全一致。 */
	public List<String> compare(List<Surface.Type> expected, List<Surface.Type> actual) {
		return Manifest.diff(overlayExpected(expected), overlayActual(actual, expected));
	}
}

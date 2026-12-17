package emit;

import java.util.ArrayList;
import java.util.List;

import model.Manifest;
import plan.Plan;

/**
 * 描述符/泛型签名 → Java 源写法的渲染（M0 只需覆盖 LS-1 fixture 用到的构造，
 * 其余构造按 {@code E_TYPE_UNMAPPED} 失败关闭）。
 *
 * <p>类型基元由 {@code type-map.json} 提供写法；泛型实参来自 {@code Signature} 属性，逐字保留。
 */
public final class JavaTypes {

	private final Plan plan;
	private String sig;
	private int pos;

	private JavaTypes(Plan plan) {
		this.plan = plan;
	}

	/** 字段/参数/返回值：描述符 → Java 类型。 */
	public static String descriptorType(Plan plan, String descriptor) {
		return new JavaTypes(plan).fieldDescriptor(descriptor, 0, descriptor.length());
	}

	/** 方法描述符的参数表。 */
	public static List<String> parameterTypes(Plan plan, String methodDescriptor) {
		JavaTypes t = new JavaTypes(plan);
		t.sig = methodDescriptor;
		t.pos = 1;
		List<String> out = new ArrayList<>();
		while (t.sig.charAt(t.pos) != ')') {
			out.add(t.fieldDescriptor(methodDescriptor, t.pos, 0));
			// fieldDescriptor 会推进 pos 到该类型之后
		}
		return out;
	}

	/** 方法描述符的返回类型（void → {@code void}）。 */
	public static String returnType(Plan plan, String methodDescriptor) {
		int close = methodDescriptor.indexOf(')');
		return descriptorType(plan, methodDescriptor.substring(close + 1));
	}

	/** 泛型签名解析结果。 */
	public record MethodSig(String typeParams, List<String> params, String returns,
			List<String> thrown) {
	}

	public record ClassSig(String typeParams, String superType, List<String> interfaces) {
	}

	/** 解析 {@code MethodSignature}；失败按 {@code E_SIGNATURE_UNSUPPORTED} 退出。 */
	public static MethodSig methodSignature(Plan plan, String signature) {
		JavaTypes t = new JavaTypes(plan);
		t.sig = signature;
		t.pos = 0;
		String typeParams = t.typeParameters();
		if (t.sig.charAt(t.pos) != '(') {
			throw new model.ProxyException("E_SIGNATURE_UNSUPPORTED",
				"method signature is missing '(': " + signature, 2);
		}
		t.pos++;
		List<String> params = new ArrayList<>();
		while (t.sig.charAt(t.pos) != ')') {
			params.add(t.type());
		}
		t.pos++;
		String returns = t.type();
		List<String> thrown = new ArrayList<>();
		while (t.pos < t.sig.length() && t.sig.charAt(t.pos) == '^') {
			t.pos++;
			thrown.add(t.type());
		}
		return new MethodSig(typeParams, params, returns, thrown);
	}

	/** 解析 {@code ClassSignature}。 */
	public static ClassSig classSignature(Plan plan, String signature) {
		JavaTypes t = new JavaTypes(plan);
		t.sig = signature;
		t.pos = 0;
		String typeParams = t.typeParameters();
		String superType = t.type();
		List<String> interfaces = new ArrayList<>();
		while (t.pos < t.sig.length()) {
			interfaces.add(t.type());
		}
		return new ClassSig(typeParams, superType, interfaces);
	}

	// ---------------------------------------------------------------- 内部

	/** 从当前 pos 读一个字段描述符并推进 pos；end 是描述符边界（描述符模式）。 */
	private String fieldDescriptor(String descriptor, int start, int end) {
		this.sig = descriptor;
		this.pos = start;
		return descriptorType();
	}

	private String descriptorType() {
		char c = sig.charAt(pos);
		switch (c) {
			case '[': {
				pos++;
				return descriptorType() + "[]";
			}
			case 'V':
				pos++;
				return "void";
			case 'B':
			case 'C':
			case 'D':
			case 'F':
			case 'I':
			case 'J':
			case 'S':
			case 'Z':
				pos++;
				return plan.javaType(String.valueOf(c));
			case 'L': {
				int semi = sig.indexOf(';', pos);
				String key = sig.substring(pos, semi + 1);
				pos = semi + 1;
				return plan.javaType(key);
			}
			default:
				throw new model.ProxyException("E_TYPE_UNMAPPED",
					"unsupported descriptor character '" + c + "' in " + sig, 2);
		}
	}

	/** 从当前 pos 读一个签名类型（可含泛型）并渲染为 Java 源。 */
	private String type() {
		char c = sig.charAt(pos);
		switch (c) {
			case '[':
				pos++;
				return type() + "[]";
			case 'V':
				pos++;
				return "void";
			case 'B':
			case 'C':
			case 'D':
			case 'F':
			case 'I':
			case 'J':
			case 'S':
			case 'Z':
				pos++;
				return plan.javaType(String.valueOf(c));
			case 'T': {
				int semi = sig.indexOf(';', pos);
				String name = sig.substring(pos + 1, semi);
				pos = semi + 1;
				return name;
			}
			case 'L': {
				pos++;
				int semi = endOfClassType(pos);
				int lt = sig.indexOf('<', pos);
				boolean hasArgs = lt >= 0 && lt < semi;
				int nameEnd = hasArgs ? lt : semi;
				String name = plan.javaType("L" + sig.substring(pos, nameEnd) + ";");
				if (!hasArgs) {
					pos = semi + 1;
					return name;
				}
				pos = lt + 1;
				StringBuilder sb = new StringBuilder(name).append('<');
				boolean first = true;
				while (sig.charAt(pos) != '>') {
					if (!first) {
						sb.append(", ");
					}
					first = false;
					sb.append(typeArgument());
				}
				pos = semi + 1;
				return sb.append('>').toString();
			}
			default:
				throw new model.ProxyException("E_SIGNATURE_UNSUPPORTED",
					"unsupported signature character '" + c + "' in " + sig, 2);
		}
	}

	/** 从 pos 起找到类类型的结束分号（跳过泛型实参内部的 {@code <...>;}）。 */
	private int endOfClassType(int from) {
		int depth = 0;
		for (int i = from; i < sig.length(); i++) {
			char c = sig.charAt(i);
			if (c == '<') {
				depth++;
			}
			else if (c == '>') {
				depth--;
			}
			else if (c == ';' && depth == 0) {
				return i;
			}
		}
		throw new model.ProxyException("E_SIGNATURE_UNSUPPORTED",
			"unterminated class type in signature: " + sig, 2);
	}

	private String typeArgument() {
		char c = sig.charAt(pos);
		if (c == '*') {
			pos++;
			return "?";
		}
		if (c == '+') {
			pos++;
			return "? extends " + type();
		}
		if (c == '-') {
			pos++;
			return "? super " + type();
		}
		return type();
	}

	/** {@code <T:...;U:...;>} → {@code <T extends ..., U>}；无类型参数返回空串。 */
	private String typeParameters() {
		if (pos >= sig.length() || sig.charAt(pos) != '<') {
			return "";
		}
		pos++;
		List<String> decls = new ArrayList<>();
		while (sig.charAt(pos) != '>') {
			int colon = sig.indexOf(':', pos);
			String name = sig.substring(pos, colon);
			pos = colon + 1;
			List<String> bounds = new ArrayList<>();
			// 类边界可以为空（签名写作 "T::Ljava/lang/Comparable<TT;>;"），此时只有一个接口边界。
			if (sig.charAt(pos) != ':') {
				String cls = type();
				if (!"java.lang.Object".equals(cls)) {
					bounds.add(cls);
				}
			}
			while (pos < sig.length() && sig.charAt(pos) == ':') {
				pos++;
				bounds.add(type());
			}
			decls.add(bounds.isEmpty() ? name : name + " extends " + String.join(" & ", bounds));
		}
		pos++;
		return "<" + String.join(", ", decls) + "> ";
	}

	/** 供 emit 侧统一取模板 hash 用。 */
	public static String templateHash(String templates) {
		return Manifest.sha256Hex(templates);
	}
}

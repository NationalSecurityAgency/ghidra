package model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 签名面模型（M0 的中性层）：只描述"声明的形状"，不含任何代码体。
 *
 * <p>Java 专有字段（descriptor/signature/throws/参数名/annotations/default/bridge/synthetic）
 * 收在本类的成员字段里，仅供 {@code source} 与 {@code emit} 的 Java 实现使用；共享的
 * {@link CallableEntity} 不引用它们（§13.3.1 的边界在 M0 以"包内可见 + 文档"约束）。
 */
public final class Surface {

	private Surface() {
	}

	/** 成员种类；序号即清单排序的 kind rank（field &lt; constructor &lt; method &lt; nested）。 */
	public enum MemberKind {
		FIELD, CONSTRUCTOR, METHOD, NESTED
	}

	/** 一个类/接口/枚举/注解/record 的声明面。 */
	public static final class Type {
		public final String fqn;
		public final String kind;
		public final List<String> modifiers;
		public final String signature;
		public final String superName;
		public final List<String> interfaces;
		public final List<Annotation> annotations;
		public final List<Member> members;
		public final String outer;
		public final String internalName;

		public Type(String fqn, String kind, List<String> modifiers, String signature,
				String superName, List<String> interfaces, List<Annotation> annotations,
				List<Member> members, String outer, String internalName) {
			this.fqn = fqn;
			this.kind = kind;
			this.modifiers = List.copyOf(modifiers);
			this.signature = signature;
			this.superName = superName;
			this.interfaces = List.copyOf(interfaces);
			this.annotations = List.copyOf(annotations);
			this.members = List.copyOf(members);
			this.outer = outer;
			this.internalName = internalName;
		}

		public String simpleName() {
			int dot = fqn.lastIndexOf('.');
			return dot < 0 ? fqn : fqn.substring(dot + 1);
		}

		public String packageName() {
			int dot = fqn.lastIndexOf('.');
			return dot < 0 ? "" : fqn.substring(0, dot);
		}
	}

	/** 一个字段/构造器/方法/嵌套类型。 */
	public static final class Member {
		public final MemberKind kind;
		public final String name;
		public final String descriptor;
		public final String signature;
		public final List<String> modifiers;
		public final List<String> throwsTypes;
		public final List<Annotation> annotations;
		public final List<String> parameters;
		public final boolean isDefault;
		public final boolean bridge;
		public final boolean synthetic;
		public final String constant;

		public Member(MemberKind kind, String name, String descriptor, String signature,
				List<String> modifiers, List<String> throwsTypes, List<Annotation> annotations,
				List<String> parameters, boolean isDefault, boolean bridge, boolean synthetic,
				String constant) {
			this.kind = kind;
			this.name = name;
			this.descriptor = descriptor;
			this.signature = signature;
			this.modifiers = List.copyOf(modifiers);
			this.throwsTypes = List.copyOf(throwsTypes);
			this.annotations = List.copyOf(annotations);
			this.parameters = Collections.unmodifiableList(new ArrayList<>(parameters));
			this.isDefault = isDefault;
			this.bridge = bridge;
			this.synthetic = synthetic;
			this.constant = constant;
		}

		/** 成员的稳定键：清单排序与错误信息共用。 */
		public String key() {
			return kind.name() + "#" + name + "#" + descriptor;
		}

		public boolean isPublicOrProtected() {
			return modifiers.contains("public") || modifiers.contains("protected");
		}

		public boolean isStatic() {
			return modifiers.contains("static");
		}
	}

	/** 一个注解（描述符 + 显式给出的元素；缺省值不补）。 */
	public static final class Annotation {
		public final String type;
		public final List<Element> elements;

		public Annotation(String type, List<Element> elements) {
			this.type = type;
			this.elements = List.copyOf(elements);
		}
	}

	public static final class Element {
		public final String name;
		public final Value value;

		public Element(String name, Value value) {
			this.name = name;
			this.value = value;
		}
	}

	/**
	 * 注解元素值。{@code kind} 取 string/boolean/byte/short/char/int/long/float/double/enum/
	 * class/annotation/array；{@code text} 为稳定字符串形式，{@code items} 只用于
	 * annotation/array 的嵌套值。
	 */
	public static final class Value {
		public final String kind;
		public final String text;
		public final List<Value> items;

		public Value(String kind, String text, List<Value> items) {
			this.kind = kind;
			this.text = text;
			this.items = List.copyOf(items == null ? new ArrayList<>() : items);
		}
	}

	/** 六元组之一：生成器版本。 */
	public static final String GENERATOR_NAME = "proxygen";
}

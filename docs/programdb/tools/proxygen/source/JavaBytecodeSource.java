package source;

import java.io.IOException;
import java.lang.classfile.Annotation;
import java.lang.classfile.AnnotationElement;
import java.lang.classfile.AnnotationValue;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.FieldModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.attribute.ConstantValueAttribute;
import java.lang.classfile.attribute.ExceptionsAttribute;
import java.lang.classfile.attribute.MethodParametersAttribute;
import java.lang.classfile.attribute.RecordAttribute;
import java.lang.classfile.attribute.SignatureAttribute;
import java.lang.classfile.constantpool.ClassEntry;
import java.lang.classfile.constantpool.Utf8Entry;
import java.lang.reflect.AccessFlag;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import model.ProxyException;
import model.Surface;

/**
 * 字节码来源（§3.1/§3.2）：用 JDK 25 内置 {@code java.lang.classfile} 直接读编译产物，
 * 不读源码、不引入 ASM。
 *
 * <p>采集口径：类修饰符/父类/接口表、泛型 {@code Signature}、方法描述符/修饰符、
 * {@code throws}、注解（含显式给出的值）、参数名（无则 null）、接口默认方法标记、
 * bridge/synthetic 标记、字段 {@code ConstantValue}、嵌套类。代码体不采集。
 *
 * <p>确定性：目录遍历结果先按路径排序；类与成员在清单写出阶段再排序。
 */
public final class JavaBytecodeSource {

	private static final Pattern MODULE_INFO = Pattern.compile("(^|/)module-info\\.class$");
	private static final Pattern PACKAGE_INFO = Pattern.compile("(^|/)package-info\\.class$");

	private final List<Path> roots;
	private final List<Pattern> includes;

	public JavaBytecodeSource(List<Path> roots, List<String> includeGlobs) {
		this.roots = List.copyOf(roots);
		this.includes = new ArrayList<>();
		for (String g : includeGlobs) {
			this.includes.add(Pattern.compile(globToRegex(g)));
		}
	}

	/** 采集全部匹配的类（按 fqn 排序由清单写出阶段完成，这里只保证输入顺序确定）。 */
	public List<Surface.Type> read() {
		return read(true);
	}

	/**
	 * 全量扫描：与 {@link #read()} 同一套解析，但不按 public/protected 过滤类型与成员。
	 *
	 * <p>计划校验（包可见构造器）、Mode B 的 base 可见性与 C1 门禁都需要看到包可见声明；
	 * 这些声明永远不进清单，只在工具内部做结构校验。
	 */
	public List<Surface.Type> readAll() {
		return read(false);
	}

	private List<Surface.Type> read(boolean apiOnly) {
		List<Path> files = new ArrayList<>();
		for (Path root : roots) {
			if (!Files.isDirectory(root)) {
				throw new ProxyException("E_CLASSES_MISSING",
					"class directory does not exist: " + root, 2);
			}
			try (Stream<Path> walk = Files.walk(root)) {
				walk.filter(Files::isRegularFile)
						.filter(p -> p.toString().endsWith(".class"))
						.forEach(files::add);
			}
			catch (IOException e) {
				throw new ProxyException("E_CLASSES_MISSING",
					"cannot walk class directory " + root + ": " + e.getMessage(), 2);
			}
		}
		files.sort((a, b) -> a.toString().compareTo(b.toString()));

		TreeMap<String, Surface.Type> types = new TreeMap<>();
		for (Path file : files) {
			String name = file.getFileName().toString();
			if (MODULE_INFO.matcher(name).find() || PACKAGE_INFO.matcher(name).find()) {
				continue;
			}
			Surface.Type t = readOne(file, apiOnly);
			if (apiOnly && !isApiType(t)) {
				continue;
			}
			if (included(t.fqn)) {
				types.put(t.fqn, t);
			}
		}
		List<Surface.Type> out = new ArrayList<>(types.values());
		// 外层不在清单里的嵌套类也不属于签名面（外层被可见性过滤时，嵌套类随之失效）
		boolean dropped = true;
		while (dropped) {
			dropped = false;
			Set<String> known = new HashSet<>();
			for (Surface.Type t : out) {
				known.add(t.fqn);
			}
			dropped = out.removeIf(t -> t.outer != null && !known.contains(t.outer));
		}
		attachNested(out);
		return out;
	}

	/**
	 * 签名面只含 public/protected 类型：匿名类、局部类、私有与包内类型都不进清单。
	 * 匿名类的编号由编译器生成，增删一个匿名类就会改变后续编号，一旦进基线，每次重构都会
	 * 变成"签名漂移"。
	 */
	private static boolean isApiType(Surface.Type t) {
		for (String m : t.modifiers) {
			if ("public".equals(m) || "protected".equals(m)) {
				return true;
			}
		}
		return false;
	}

	private boolean included(String fqn) {
		if (includes.isEmpty()) {
			return true;
		}
		for (Pattern p : includes) {
			if (p.matcher(fqn).matches()) {
				return true;
			}
		}
		return false;
	}

	static String globToRegex(String glob) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < glob.length(); i++) {
			char c = glob.charAt(i);
			if (c == '*') {
				if (i + 1 < glob.length() && glob.charAt(i + 1) == '*') {
					sb.append(".*");
					i++;
				}
				else {
					sb.append("[^.]*");
				}
			}
			else if (c == '.') {
				sb.append("\\.");
			}
			else {
				sb.append(Pattern.quote(String.valueOf(c)));
			}
		}
		return sb.toString();
	}

	private Surface.Type readOne(Path file, boolean apiOnly) {
		byte[] bytes;
		try {
			bytes = Files.readAllBytes(file);
		}
		catch (IOException e) {
			throw new ProxyException("E_CLASSES_MISSING",
				"cannot read " + file + ": " + e.getMessage(), 2);
		}
		ClassModel cm = ClassFile.of().parse(bytes);
		String internal = cm.thisClass().asInternalName();
		String fqn = internal.replace('/', '.').replace('$', '.');
		Set<AccessFlag> flags = cm.flags().flags();
		String kind = kindOf(flags, cm);

		List<Surface.Member> members = new ArrayList<>();
		for (FieldModel f : cm.fields()) {
			if (apiOnly && !isApi(f.flags().flags())) {
				continue;
			}
			members.add(field(f));
		}
		for (MethodModel m : cm.methods()) {
			if (apiOnly && !isApi(m.flags().flags())) {
				continue;
			}
			members.add(method(m, "interface".equals(kind) || "annotation".equals(kind)));
		}

		List<String> interfaces = new ArrayList<>();
		for (ClassEntry e : cm.interfaces()) {
			interfaces.add(e.asInternalName().replace('/', '.').replace('$', '.'));
		}
		Optional<ClassEntry> superEntry = cm.superclass();
		String superName = superEntry.map(e -> e.asInternalName().replace('/', '.').replace('$', '.'))
				.orElse(null);
		String signature = cm.findAttribute(Attributes.signature())
				.map(SignatureAttribute::signature)
				.map(Utf8Entry::stringValue)
				.orElse(null);
		String outer = internal.indexOf('$') > 0
				? internal.substring(0, internal.lastIndexOf('$')).replace('/', '.').replace('$', '.')
				: null;
		return new Surface.Type(fqn, kind, modifierNames(flags), signature, superName, interfaces,
			annotations(cm), members, outer, internal);
	}

	private static String kindOf(Set<AccessFlag> flags, ClassModel cm) {
		if (flags.contains(AccessFlag.ANNOTATION)) {
			return "annotation";
		}
		if (flags.contains(AccessFlag.INTERFACE)) {
			return "interface";
		}
		if (cm.findAttribute(Attributes.record()).isPresent()) {
			return "record";
		}
		if (flags.contains(AccessFlag.ENUM)) {
			return "enum";
		}
		return "class";
	}

	/** 只采集 public/protected 的声明（§6.1 的 declared 面口径）。 */
	private static boolean isApi(Set<AccessFlag> flags) {
		return flags.contains(AccessFlag.PUBLIC) || flags.contains(AccessFlag.PROTECTED);
	}

	private static List<String> modifierNames(Set<AccessFlag> flags) {
		List<String> out = new ArrayList<>();
		for (AccessFlag f : AccessFlag.values()) {
			// SUPER 是编译器产物，不是源码修饰符，剔除以免噪声进入清单。
			if (f == AccessFlag.SUPER) {
				continue;
			}
			if (flags.contains(f) && f.mask() != 0) {
				out.add(f.name().toLowerCase(Locale.ROOT));
			}
		}
		return out;
	}

	private Surface.Member field(FieldModel f) {
		String constant = f.findAttribute(Attributes.constantValue())
				.map(ConstantValueAttribute::constant)
				.map(c -> {
					Object v = c.constantValue();
					return v instanceof String s ? s : String.valueOf(v);
				})
				.orElse(null);
		String signature = f.findAttribute(Attributes.signature())
				.map(SignatureAttribute::signature)
				.map(Utf8Entry::stringValue)
				.orElse(null);
		return new Surface.Member(Surface.MemberKind.FIELD, f.fieldName().stringValue(),
			f.fieldType().stringValue(), signature, modifierNames(f.flags().flags()), List.of(),
			annotations(f), List.of(), false, false,
			f.flags().flags().contains(AccessFlag.SYNTHETIC), constant);
	}

	private Surface.Member method(MethodModel m, boolean ownerIsInterface) {
		Set<AccessFlag> flags = m.flags().flags();
		String signature = m.findAttribute(Attributes.signature())
				.map(SignatureAttribute::signature)
				.map(Utf8Entry::stringValue)
				.orElse(null);
		List<String> thrown = new ArrayList<>();
		m.findAttribute(Attributes.exceptions())
				.map(ExceptionsAttribute::exceptions)
				.ifPresent(list -> list.forEach(
					e -> thrown.add(e.asInternalName().replace('/', '.').replace('$', '.'))));
		List<String> params = new ArrayList<>();
		Optional<MethodParametersAttribute> mp = m.findAttribute(Attributes.methodParameters());
		if (mp.isPresent()) {
			mp.get().parameters().forEach(
				p -> params.add(p.name().map(Utf8Entry::stringValue).orElse(null)));
		}
		boolean isCtor = "<init>".equals(m.methodName().stringValue());
		boolean isDefault = ownerIsInterface && !isCtor && !flags.contains(AccessFlag.ABSTRACT)
				&& !flags.contains(AccessFlag.STATIC) && !flags.contains(AccessFlag.PRIVATE);
		return new Surface.Member(isCtor ? Surface.MemberKind.CONSTRUCTOR : Surface.MemberKind.METHOD,
			m.methodName().stringValue(), m.methodType().stringValue(), signature,
			modifierNames(flags), thrown, annotations(m), params, isDefault,
			flags.contains(AccessFlag.BRIDGE), flags.contains(AccessFlag.SYNTHETIC), null);
	}

	private static List<Surface.Annotation> annotations(
			java.lang.classfile.AttributedElement element) {
		List<Surface.Annotation> out = new ArrayList<>();
		element.findAttribute(Attributes.runtimeVisibleAnnotations())
				.ifPresent(a -> a.annotations().forEach(x -> out.add(annotation(x))));
		element.findAttribute(Attributes.runtimeInvisibleAnnotations())
				.ifPresent(a -> a.annotations().forEach(x -> out.add(annotation(x))));
		return out;
	}

	private static Surface.Annotation annotation(Annotation a) {
		List<Surface.Element> els = new ArrayList<>();
		for (AnnotationElement e : a.elements()) {
			els.add(new Surface.Element(e.name().stringValue(), value(e.value())));
		}
		return new Surface.Annotation(a.className().stringValue(), els);
	}

	/**
	 * 注解值→稳定表示。Class/Enum 常量按 §4.6 记为字符串形式；数组与嵌套注解走 {@code items}。
	 */
	private static Surface.Value value(AnnotationValue v) {
		return switch (v.tag()) {
			case AnnotationValue.TAG_STRING ->
				new Surface.Value("string", ((AnnotationValue.OfString) v).stringValue(), null);
			case AnnotationValue.TAG_BOOLEAN ->
				new Surface.Value("boolean", String.valueOf(((AnnotationValue.OfBoolean) v).booleanValue()),
					null);
			case AnnotationValue.TAG_BYTE ->
				new Surface.Value("byte", String.valueOf(((AnnotationValue.OfByte) v).byteValue()), null);
			case AnnotationValue.TAG_SHORT ->
				new Surface.Value("short", String.valueOf(((AnnotationValue.OfShort) v).shortValue()), null);
			case AnnotationValue.TAG_CHAR ->
				new Surface.Value("char", String.valueOf(((AnnotationValue.OfChar) v).charValue()), null);
			case AnnotationValue.TAG_INT ->
				new Surface.Value("int", String.valueOf(((AnnotationValue.OfInt) v).intValue()), null);
			case AnnotationValue.TAG_LONG ->
				new Surface.Value("long", String.valueOf(((AnnotationValue.OfLong) v).longValue()), null);
			case AnnotationValue.TAG_FLOAT ->
				new Surface.Value("float", String.valueOf(((AnnotationValue.OfFloat) v).floatValue()), null);
			case AnnotationValue.TAG_DOUBLE ->
				new Surface.Value("double", String.valueOf(((AnnotationValue.OfDouble) v).doubleValue()),
					null);
			case AnnotationValue.TAG_ENUM -> {
				AnnotationValue.OfEnum e = (AnnotationValue.OfEnum) v;
				yield new Surface.Value("enum",
					e.className().stringValue() + "." + e.constantName().stringValue(), null);
			}
			case AnnotationValue.TAG_CLASS ->
				new Surface.Value("class", ((AnnotationValue.OfClass) v).className().stringValue(), null);
			case AnnotationValue.TAG_ANNOTATION -> new Surface.Value("annotation",
				annotationText(((AnnotationValue.OfAnnotation) v).annotation()), null);
			case AnnotationValue.TAG_ARRAY -> {
				List<Surface.Value> items = new ArrayList<>();
				for (AnnotationValue c : ((AnnotationValue.OfArray) v).values()) {
					items.add(value(c));
				}
				yield new Surface.Value("array", null, items);
			}
			default -> throw new ProxyException("E_ANNOTATION_UNSUPPORTED",
				"annotation value tag " + v.tag() + " has no stable representation", 2);
		};
	}

	/** 嵌套注解的稳定文本形式：{@code @Ltype;(name=kind:text,...)}。 */
	private static String annotationText(Annotation a) {
		StringBuilder sb = new StringBuilder("@" + a.className().stringValue() + "(");
		boolean first = true;
		for (AnnotationElement e : a.elements()) {
			if (!first) {
				sb.append(',');
			}
			first = false;
			Surface.Value v = value(e.value());
			sb.append(e.name().stringValue()).append('=').append(v.kind).append(':').append(v.text);
		}
		return sb.append(')').toString();
	}

	/**
	 * 给外层类补 {@code nested} 成员：嵌套类在字节码里是独立 class 文件，但它是外层的声明面之一
	 * （§3.2 InnerClasses）。M0 只登记"名字 + 描述符 + 修饰符"，不复制内层成员。
	 */
	private static void attachNested(List<Surface.Type> types) {
		TreeMap<String, Surface.Type> byFqn = new TreeMap<>();
		for (Surface.Type t : types) {
			byFqn.put(t.fqn, t);
		}
		TreeMap<String, List<Surface.Member>> additions = new TreeMap<>();
		for (Surface.Type t : types) {
			if (t.outer == null || !byFqn.containsKey(t.outer)) {
				continue;
			}
			String name = t.fqn.substring(t.fqn.lastIndexOf('.') + 1);
			List<String> mods = new ArrayList<>();
			for (String m : t.modifiers) {
				if ("public".equals(m) || "private".equals(m) || "protected".equals(m) ||
					"static".equals(m) || "final".equals(m) || "abstract".equals(m) ||
					"interface".equals(m) || "enum".equals(m) || "record".equals(m)) {
					mods.add(m);
				}
			}
			additions.computeIfAbsent(t.outer, k -> new ArrayList<>())
					.add(new Surface.Member(Surface.MemberKind.NESTED, name, "L" + t.internalName + ";",
						null, mods, List.of(), List.of(), List.of(), false, false, false, null));
		}
		for (var e : additions.entrySet()) {
			Surface.Type outer = byFqn.get(e.getKey());
			if (outer == null) {
				continue;
			}
			List<Surface.Member> merged = new ArrayList<>(outer.members);
			merged.addAll(e.getValue());
			Surface.Type rebuilt = new Surface.Type(outer.fqn, outer.kind, outer.modifiers,
				outer.signature, outer.superName, outer.interfaces, outer.annotations, merged,
				outer.outer, outer.internalName);
			int idx = types.indexOf(outer);
			types.set(idx, rebuilt);
		}
	}
}

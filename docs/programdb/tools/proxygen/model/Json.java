package model;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 最小 JSON 模型（M0）：只服务清单与计划的读写，不引入第三方依赖。
 *
 * <p>写出为 canonical 形态（§3.3）：对象按插入顺序（调用方按 schema 顺序插入）、标量数组同行、
 * 对象数组逐元素换行、2 空格缩进、UTF-8 无 BOM、LF、文件末换行、非 ASCII 原样输出。
 * 该形态是确定的：同一输入对象图必得同一字节串。
 */
public final class Json {

	public enum Kind {
		OBJECT, ARRAY, STRING, NUMBER, BOOLEAN, NULL
	}

	private final Kind kind;
	private final Object value;

	private Json(Kind kind, Object value) {
		this.kind = kind;
		this.value = value;
	}

	public static Json obj() {
		return new Json(Kind.OBJECT, new LinkedHashMap<String, Json>());
	}

	public static Json arr() {
		return new Json(Kind.ARRAY, new ArrayList<Json>());
	}

	public static Json of(String s) {
		return s == null ? nullValue() : new Json(Kind.STRING, s);
	}

	public static Json of(long n) {
		return new Json(Kind.NUMBER, Long.valueOf(n));
	}

	public static Json of(boolean b) {
		return new Json(Kind.BOOLEAN, Boolean.valueOf(b));
	}

	public static Json nullValue() {
		return new Json(Kind.NULL, null);
	}

	public Kind kind() {
		return kind;
	}

	public Json put(String key, Json v) {
		object().put(key, v == null ? nullValue() : v);
		return this;
	}

	public Json put(String key, String v) {
		return put(key, of(v));
	}

	public Json add(Json v) {
		array().add(v == null ? nullValue() : v);
		return this;
	}

	public Json add(String v) {
		return add(of(v));
	}

	@SuppressWarnings("unchecked")
	public Map<String, Json> object() {
		if (kind != Kind.OBJECT) {
			throw new IllegalStateException("not an object: " + kind);
		}
		return (Map<String, Json>) value;
	}

	@SuppressWarnings("unchecked")
	public List<Json> array() {
		if (kind != Kind.ARRAY) {
			throw new IllegalStateException("not an array: " + kind);
		}
		return (List<Json>) value;
	}

	public Json get(String key) {
		return object().get(key);
	}

	public boolean has(String key) {
		return object().containsKey(key);
	}

	public String asString() {
		if (kind != Kind.STRING) {
			throw new IllegalStateException("not a string: " + kind);
		}
		return (String) value;
	}

	/** 取字符串，缺省（含 null 值）返回 {@code fallback}。 */
	public String stringOr(String key, String fallback) {
		Json v = get(key);
		return v == null || v.kind == Kind.NULL ? fallback : v.asString();
	}

	public boolean asBoolean() {
		if (kind != Kind.BOOLEAN) {
			throw new IllegalStateException("not a boolean: " + kind);
		}
		return ((Boolean) value).booleanValue();
	}

	/** 取布尔值，缺省（含 null 值）返回 {@code fallback}。 */
	public boolean booleanOr(String key, boolean fallback) {
		Json v = get(key);
		return v == null || v.kind == Kind.NULL ? fallback : v.asBoolean();
	}

	public long asLong() {
		if (kind != Kind.NUMBER) {
			throw new IllegalStateException("not a number: " + kind);
		}
		return ((Long) value).longValue();
	}

	public List<Json> listOr(String key) {
		Json v = get(key);
		if (v == null || v.kind == Kind.NULL) {
			return List.of();
		}
		return v.array();
	}

	/** 字符串数组；缺省返回空表。数组元素允许为 {@code null}（如无名的 MethodParameters 项）。 */
	public List<String> stringsOr(String key) {
		List<String> out = new ArrayList<>();
		for (Json v : listOr(key)) {
			out.add(v.kind == Kind.NULL ? null : v.asString());
		}
		return out;
	}

	// ---------------------------------------------------------------- 写出

	/** canonical 形态的 JSON 文本（末尾带一个 LF）。 */
	public String write() {
		StringBuilder sb = new StringBuilder();
		write(sb, this, 0);
		sb.append('\n');
		return sb.toString();
	}

	private static void write(StringBuilder sb, Json node, int depth) {
		switch (node.kind) {
			case OBJECT -> writeObject(sb, node.object(), depth);
			case ARRAY -> writeArray(sb, node.array(), depth);
			case STRING -> writeString(sb, (String) node.value);
			case NUMBER -> sb.append(((Long) node.value).longValue());
			case BOOLEAN -> sb.append(((Boolean) node.value).booleanValue() ? "true" : "false");
			case NULL -> sb.append("null");
		}
	}

	private static void writeObject(StringBuilder sb, Map<String, Json> map, int depth) {
		if (map.isEmpty()) {
			sb.append("{}");
			return;
		}
		sb.append("{\n");
		int i = 0;
		for (Map.Entry<String, Json> e : map.entrySet()) {
			indent(sb, depth + 1);
			writeString(sb, e.getKey());
			sb.append(": ");
			write(sb, e.getValue(), depth + 1);
			i++;
			if (i < map.size()) {
				sb.append(',');
			}
			sb.append('\n');
		}
		indent(sb, depth);
		sb.append('}');
	}

	private static void writeArray(StringBuilder sb, List<Json> list, int depth) {
		if (list.isEmpty()) {
			sb.append("[]");
			return;
		}
		boolean scalars = true;
		for (Json v : list) {
			if (v.kind == Kind.OBJECT || v.kind == Kind.ARRAY) {
				scalars = false;
				break;
			}
		}
		if (scalars) {
			sb.append('[');
			for (int i = 0; i < list.size(); i++) {
				if (i > 0) {
					sb.append(", ");
				}
				write(sb, list.get(i), depth);
			}
			sb.append(']');
			return;
		}
		sb.append("[\n");
		for (int i = 0; i < list.size(); i++) {
			indent(sb, depth + 1);
			write(sb, list.get(i), depth + 1);
			if (i + 1 < list.size()) {
				sb.append(',');
			}
			sb.append('\n');
		}
		indent(sb, depth);
		sb.append(']');
	}

	private static void indent(StringBuilder sb, int depth) {
		for (int i = 0; i < depth; i++) {
			sb.append("  ");
		}
	}

	private static void writeString(StringBuilder sb, String s) {
		sb.append('"');
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			switch (c) {
				case '"' -> sb.append("\\\"");
				case '\\' -> sb.append("\\\\");
				case '\n' -> sb.append("\\n");
				case '\r' -> sb.append("\\r");
				case '\t' -> sb.append("\\t");
				case '\b' -> sb.append("\\b");
				case '\f' -> sb.append("\\f");
				default -> {
					if (c < 0x20) {
						sb.append(String.format("\\u%04x", Integer.valueOf(c)));
					}
					else {
						sb.append(c);
					}
				}
			}
		}
		sb.append('"');
	}

	// ---------------------------------------------------------------- 解析

	/** 严格解析：语法错误抛 {@link IllegalArgumentException}（调用方转 exit 2）。 */
	public static Json parse(String text) {
		Parser p = new Parser(text);
		p.skipWs();
		Json v = p.value();
		p.skipWs();
		if (!p.atEnd()) {
			throw p.error("trailing content");
		}
		return v;
	}

	private static final class Parser {
		private final String s;
		private int i;

		Parser(String s) {
			this.s = s;
			this.i = 0;
		}

		boolean atEnd() {
			return i >= s.length();
		}

		IllegalArgumentException error(String msg) {
			return new IllegalArgumentException("json: " + msg + " at offset " + i);
		}

		void skipWs() {
			while (i < s.length()) {
				char c = s.charAt(i);
				if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
					i++;
				}
				else {
					return;
				}
			}
		}

		char peek() {
			if (i >= s.length()) {
				throw error("unexpected end");
			}
			return s.charAt(i);
		}

		void expect(char c) {
			if (peek() != c) {
				throw error("expected '" + c + "'");
			}
			i++;
		}

		Json value() {
			char c = peek();
			switch (c) {
				case '{':
					return object();
				case '[':
					return array();
				case '"':
					return Json.of(string());
				case 't':
					literal("true");
					return Json.of(true);
				case 'f':
					literal("false");
					return Json.of(false);
				case 'n':
					literal("null");
					return Json.nullValue();
				default:
					return number();
			}
		}

		void literal(String lit) {
			if (!s.startsWith(lit, i)) {
				throw error("expected " + lit);
			}
			i += lit.length();
		}

		Json object() {
			expect('{');
			Json o = Json.obj();
			skipWs();
			if (peek() == '}') {
				i++;
				return o;
			}
			while (true) {
				skipWs();
				String key = string();
				skipWs();
				expect(':');
				skipWs();
				o.put(key, value());
				skipWs();
				char c = peek();
				if (c == ',') {
					i++;
					continue;
				}
				expect('}');
				return o;
			}
		}

		Json array() {
			expect('[');
			Json a = Json.arr();
			skipWs();
			if (peek() == ']') {
				i++;
				return a;
			}
			while (true) {
				skipWs();
				a.add(value());
				skipWs();
				char c = peek();
				if (c == ',') {
					i++;
					continue;
				}
				expect(']');
				return a;
			}
		}

		String string() {
			expect('"');
			StringBuilder sb = new StringBuilder();
			while (true) {
				char c = peek();
				i++;
				if (c == '"') {
					return sb.toString();
				}
				if (c != '\\') {
					sb.append(c);
					continue;
				}
				char e = peek();
				i++;
				switch (e) {
					case '"' -> sb.append('"');
					case '\\' -> sb.append('\\');
					case '/' -> sb.append('/');
					case 'b' -> sb.append('\b');
					case 'f' -> sb.append('\f');
					case 'n' -> sb.append('\n');
					case 'r' -> sb.append('\r');
					case 't' -> sb.append('\t');
					case 'u' -> {
						if (i + 4 > s.length()) {
							throw error("bad unicode escape");
						}
						sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
						i += 4;
					}
					default -> throw error("bad escape \\" + e);
				}
			}
		}

		Json number() {
			int start = i;
			if (peek() == '-') {
				i++;
			}
			while (!atEnd() && Character.isDigit(s.charAt(i))) {
				i++;
			}
			if (atEnd() || (s.charAt(i) != '.' && s.charAt(i) != 'e' && s.charAt(i) != 'E')) {
				return Json.of(Long.parseLong(s.substring(start, i)));
			}
			// 清单不使用浮点；出现即为输入错误，避免静默截断。
			throw error("floating point numbers are not used by this format");
		}
	}
}

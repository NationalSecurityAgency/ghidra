package proxygen.fixture.v1;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * M0 fixture 的"上游手写实现"：只用于 {@code --emit-manifest} 冻结签名面，
 * 不参与生成物的编译（与生成类同 FQN，故两者必须分开编译）。
 *
 * <p>它刻意覆盖：类级注解、类级泛型、常量字段、非 final 公有字段、构造器、重载、
 * 方法级泛型、受检异常、数组参数、嵌套静态类。
 */
@Marker(value = "baseline", level = Level.LOW, type = SampleApiImpl.class)
public class SampleApiImpl<K, V> implements SampleApi<K, V> {

	/** 常量字段：清单存 {@code ConstantValue}。 */
	public static final String TAG = "sample";

	/** 非 final 公有字段：清单只登记声明，不登记语义。 */
	public long total;

	private final long handle;

	/**
	 * 唯一构造器：Mode B 要求生成构造器只做 {@code super(handle)}。
	 *
	 * @param handle 内核句柄
	 */
	public SampleApiImpl(long handle) {
		this.handle = handle;
		this.total = 0;
	}

	@Override
	public V get(K key) throws IOException {
		return null;
	}

	@Override
	public V get(K key, int index) throws IOException {
		return null;
	}

	@Override
	public void put(K key, V value, byte[] payload) throws IOException, InterruptedException {
		this.total += payload.length;
	}

	@Override
	public <T extends Comparable<T>> T max(T a, T b) {
		return a.compareTo(b) >= 0 ? a : b;
	}

	@Override
	public List<V> values() {
		return new ArrayList<>();
	}

	@Override
	public long size() {
		return handle;
	}

	/** 嵌套静态类：清单登记为 {@code nested} 成员，同时作为独立 entry 出现。 */
	public static final class Entry {

		/** 键。 */
		public long key;

		/**
		 * @param key 键
		 */
		public Entry(long key) {
			this.key = key;
		}
	}
}

package proxygen.fixture.v1;

import java.io.IOException;
import java.util.List;

/**
 * M0 fixture 接口（mode {@code mirror}，只冻结与校验，不生成）。
 *
 * <p>覆盖：类级泛型参数、接口常量（{@code ConstantValue}）、方法级泛型 + 边界、
 * 受检异常（{@code throws}）、注解（含值）、重载、默认方法。
 */
@Marker(value = "sample-api", level = Level.HIGH, type = String.class)
public interface SampleApi<K, V> {

	/** 接口常量：清单存 {@code ConstantValue}。 */
	int DEFAULT_SIZE = 16;

	/** 读一个值（受检异常的声明面）。 */
	@Marker(value = "get", level = Level.HIGH)
	V get(K key) throws IOException;

	/** 重载：与 {@link #get(Object)} 同名前缀、不同描述符。 */
	V get(K key, int index) throws IOException;

	/** 多异常声明 + 数组参数。 */
	void put(K key, V value, byte[] payload) throws IOException, InterruptedException;

	/** 方法级泛型 + 边界（清单逐字保留 {@code Signature}）。 */
	<T extends Comparable<T>> T max(T a, T b);

	/** 泛型返回值。 */
	List<V> values();

	/** 计数（fixture 里唯一被 {@code wire} 的成员）。 */
	long size();

	/** 默认方法：清单记 {@code default:true}，实现类不必重写。 */
	default boolean isEmpty() {
		return values().isEmpty();
	}
}

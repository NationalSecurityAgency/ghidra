package proxygen.fixture.v1;

/**
 * M0 fixture 的编组工具类（手写，对应 S-1 的 {@code MemoryProxy}）：wire 成员的唯一落点。
 *
 * <p>生成壳只允许 {@code return ProxyRuntime.size(handle);} 这一种调用形态；空值/边界检查
 * 若需要也放在这里，不放进生成方法体（§4.4-2）。
 */
public final class ProxyRuntime {

	private ProxyRuntime() {
	}

	/**
	 * 计数（fixture 的 wire 成员）。
	 *
	 * @param handle 内核句柄
	 * @return 元素个数
	 */
	public static long size(long handle) {
		return handle;
	}
}

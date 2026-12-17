package ghidra.program.database.mem;

/**
 * MemoryMapDB 的 wire 句柄：只持有 Base 引用，**不是**壳自身。
 *
 * <p>helper 只调用 Base 的包可见 {@code *Body}，这些名字与壳的清单成员不同名同描述符（C1），
 * 也不经过壳的 {@code @Override}，因此没有 wire 回调环。
 */
final class MemoryMapHandle {

	private final MemoryMapDBBase base;

	MemoryMapHandle(MemoryMapDBBase base) {
		this.base = base;
	}

	MemoryMapDBBase base() {
		return base;
	}
}

package ghidra.program.database.mem;

/**
 * Mode B 的 wire 句柄：壳只把它交给 helper，**不是**壳自身。
 *
 * <p>句柄持有 map、blockId 与 Base 引用。helper 只调用 Base 的包可见 {@code *Body} 方法，
 * 这些名字与壳的清单成员不同名同描述符（C1），也不经过壳的 {@code @Override}，因此不会形成
 * wire 回调环。manager 每次现取，源文件切换后不会留下过期快照。
 */
final class MemoryBlockHandle {

	private final MemoryMapDB map;
	private final int blockId;
	private final MemoryBlockDBBase base;

	MemoryBlockHandle(MemoryMapDB map, int blockId, MemoryBlockDBBase base) {
		this.map = map;
		this.blockId = blockId;
		this.base = base;
	}

	MemoryBlockDBBase base() {
		return base;
	}

	MemoryMapDB map() {
		return map;
	}

	int blockId() {
		return blockId;
	}

	long manager() {
		return map.getNativeBufferMgrHandle();
	}
}

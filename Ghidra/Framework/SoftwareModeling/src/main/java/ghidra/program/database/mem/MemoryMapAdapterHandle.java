package ghidra.program.database.mem;

/** Mode B 句柄：helper 只持 Base，不持壳，避免回调环。 */
final class MemoryMapAdapterHandle {

	private final MemoryMapDBAdapterV3Base base;

	MemoryMapAdapterHandle(MemoryMapDBAdapterV3Base base) {
		this.base = base;
	}

	MemoryMapDBAdapterV3Base base() {
		return base;
	}
}

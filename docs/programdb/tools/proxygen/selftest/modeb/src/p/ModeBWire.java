package p;

/**
 * Mode B 自检编组类：手写，wire 成员的唯一落点。
 */
final class ModeBWire {

	private ModeBWire() {
	}

	static long size(long handle) {
		return handle;
	}

	static long total() {
		return 7L;
	}
}

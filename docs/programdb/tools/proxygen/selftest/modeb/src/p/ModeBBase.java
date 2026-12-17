package p;

/**
 * Mode B 自检基类：包可见、零 public/protected 成员（C1 与可见性门禁的正例）。
 */
class ModeBBase {

	/** wire 目标句柄；包内可见。 */
	final long handle;

	ModeBBase(long handle) {
		this.handle = handle;
	}

	ModeBBase(String tag) {
		this.handle = 0L;
	}

	static long totalBody() {
		return 7L;
	}

	/** 包成员转交落点：壳声明 {@code hook}，Base 只提供包可见体。 */
	static void hookBody(boolean on) {
	}
}

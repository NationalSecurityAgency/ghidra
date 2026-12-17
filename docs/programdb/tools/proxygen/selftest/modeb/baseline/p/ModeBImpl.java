package p;

/**
 * Mode B 自检的"存量手写实现"：只用于冻结清单与提供全量构造器（含包可见构造器）。
 */
public class ModeBImpl implements ModeBApi {

	public ModeBImpl(long handle) {
	}

	ModeBImpl(String tag) {
	}

	@Override
	public long size() {
		return 0L;
	}

	/** 静态面成员：wire 不带 handle。 */
	public static long total() {
		return 0L;
	}
}

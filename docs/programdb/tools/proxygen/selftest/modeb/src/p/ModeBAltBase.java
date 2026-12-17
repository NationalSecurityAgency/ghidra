package p;

/**
 * Mode B 自检的第二个包可见基类：只用于"计划 base 写错"的负例（描述符齐全，避免先被
 * 构造器校验拦住）。
 */
class ModeBAltBase {

	final long handle;

	ModeBAltBase(long handle) {
		this.handle = handle;
	}

	ModeBAltBase(String tag) {
		this.handle = 0L;
	}
}

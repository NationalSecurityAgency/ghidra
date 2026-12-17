package proxygen.fixture.v1;

/**
 * M0 fixture 的 Mode B 基类：只放句柄记账，**不得**声明任何 public/protected API 成员
 * （§6.1 的 Mode B 边界）。生成类 {@code SampleApiImpl} 继承本类。
 */
public abstract class SampleApiBase<K, V> {

	/** 内核句柄；包内可见，生成壳的 wire 方法直接引用。 */
	final long handle;

	/**
	 * 基类构造器（包内可见）：生成构造器只做 {@code super(handle)}。
	 *
	 * @param handle 内核句柄
	 */
	SampleApiBase(long handle) {
		this.handle = handle;
	}
}

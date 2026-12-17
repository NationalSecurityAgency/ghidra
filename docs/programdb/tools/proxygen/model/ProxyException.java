package model;

/**
 * 失败关闭的错误（§8.1）。每种失败都带 {@code E_*} 码与非零退出码：
 * {@code 1}＝漂移/违约，{@code 2}＝工具错误（输入缺失、未知格式、IO）。
 *
 * <p>生成器从不吞掉错误：捕获后统一打印 {@code <code>: <message>} 并非零退出。
 */
public final class ProxyException extends RuntimeException {

	private static final long serialVersionUID = 1L;

	private final String code;
	private final int exitCode;

	public ProxyException(String code, String message, int exitCode) {
		super(message);
		this.code = code;
		this.exitCode = exitCode;
	}

	public String code() {
		return code;
	}

	public int exitCode() {
		return exitCode;
	}

	@Override
	public String toString() {
		return code + ": " + getMessage();
	}
}

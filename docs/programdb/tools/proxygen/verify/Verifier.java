package verify;

import java.util.List;

import model.Surface;

/**
 * 校验器 SPI（§13.3.3）：把"清单"与"某个来源的实际产物"比较，返回人类可读的差异。
 *
 * <p>M0 只实现 {@link JavaBytecodeVerifier}；{@link AbiVerifier} 是显式失败桩
 * （{@code E_NOT_IMPLEMENTED}），不产出任何 T3 制品。
 */
public interface Verifier {

	/** {@code source.kind} 取值。 */
	String JAVA_BYTECODE = "java-bytecode";
	String ABI = "abi";

	String sourceKind();

	/** 差异码（漂移类统一为 {@code E_SIGNATURE_DRIFT}，T3 预留 {@code E_ABI_DRIFT}）。 */
	String driftCode();

	/**
	 * 比较两份声明面。
	 *
	 * @return 差异列表；空表＝一致
	 */
	List<String> compare(List<Surface.Type> expected, List<Surface.Type> actual);
}

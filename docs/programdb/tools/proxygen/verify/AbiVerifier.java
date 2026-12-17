package verify;

import java.util.List;

import model.ProxyException;
import model.Surface;

/**
 * T3 预留的 ABI 校验器（DA194）：M0 **不实现**，选择 {@code --source-kind abi} 时显式失败。
 *
 * <p>这里只留接口与失败桩：不新增 T3 头文件、绑定或 CI job，也不产出任何 T3 制品。
 */
public final class AbiVerifier implements Verifier {

	@Override
	public String sourceKind() {
		return ABI;
	}

	@Override
	public String driftCode() {
		return "E_ABI_DRIFT";
	}

	@Override
	public List<String> compare(List<Surface.Type> expected, List<Surface.Type> actual) {
		throw new ProxyException("E_NOT_IMPLEMENTED",
			"abi verifier is reserved for T3 and is not implemented in S-1 (DA194)", 2);
	}
}

package verify;

import java.util.List;

import model.Manifest;
import model.Surface;

/**
 * Java 字节码校验器：编译产物 declared 面 vs 清单（§7.2）。
 *
 * <p>比较口径与清单写出完全一致（同一份 canonical JSON 渲染），因此"比较相等"等价于
 * "清单逐字节可复现"，不依赖继承展开、不看代码体。
 */
public final class JavaBytecodeVerifier implements Verifier {

	@Override
	public String sourceKind() {
		return JAVA_BYTECODE;
	}

	@Override
	public String driftCode() {
		return "E_SIGNATURE_DRIFT";
	}

	@Override
	public List<String> compare(List<Surface.Type> expected, List<Surface.Type> actual) {
		return Manifest.diff(expected, actual);
	}
}

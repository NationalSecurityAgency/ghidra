package emit;

import java.util.List;
import java.util.Map;

import model.Surface;
import plan.Plan;

/**
 * 生成后端 SPI（§13.3.2）：只消费中性的声明面与计划，不读字节码、不碰 JVM 细节。
 *
 * <p>M0 只实现 {@link JavaBackend}；请求未实现的后端一律
 * {@code E_BACKEND_UNAVAILABLE} 并非零退出，不静默跳过。
 */
public interface Backend {

	/** 后端 id，与 {@code proxy-plan.json} 的 {@code backends} 取值一致。 */
	String id();

	/**
	 * 产出相对路径 → 文件内容（UTF-8、LF、末换行）。同一输入必须产出同一份字节。
	 *
	 * @param in 生成输入（六元组的 hash 也在这里）
	 */
	Map<String, String> emit(Inputs in);

	/** 生成输入。{@code manifestSha} 等用于生成物头部的六元组。 */
	record Inputs(List<Surface.Type> entries, Plan plan, String manifestSha, String planSha,
			String typeMapSha, String generatorVersion, String jdk) {
	}

	/** 后端 id 常量。 */
	String JAVA = "java";
	String RUST = "rust";
}

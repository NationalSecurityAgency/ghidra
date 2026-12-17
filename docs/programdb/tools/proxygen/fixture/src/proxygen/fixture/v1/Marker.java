package proxygen.fixture.v1;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;

/**
 * M0 fixture 注解：覆盖"注解（含值）"采集项（§3.2）。
 *
 * <p>缺省值不进入清单（§3.2「缺省值不补」），只有显式写出的元素才被采集。
 */
@Retention(RetentionPolicy.RUNTIME)
public @interface Marker {

	/** 字符串元素。 */
	String value() default "";

	/** 枚举元素，按 §4.6 记为字符串形式。 */
	Level level() default Level.LOW;

	/** Class 元素，按 §4.6 记为字符串形式。 */
	Class<?> type() default Object.class;
}

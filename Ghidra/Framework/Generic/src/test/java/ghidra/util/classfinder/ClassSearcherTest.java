/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.util.classfinder;

import static org.junit.Assert.*;

import java.lang.reflect.Constructor;
import java.util.Set;
import java.util.function.UnaryOperator;

import org.junit.Test;

public class ClassSearcherTest {
	public enum Canary {
		ALIVE, DEAD;
	}

	public static Canary canary;

	public interface TestSuper {
		// empty
	}

	public interface WrongSuper {
		// empty
	}

	public static class ClassWithStaticInitializerSideEffects implements TestSuper {
		static {
			canary = Canary.DEAD;
		}
	}

	/**
	 * Test that our safe(r) version of {@link Class#forName(String)} does not invoke any static
	 * initializer.
	 * 
	 * @throws Exception because
	 */
	@Test
	public void testForNameSafeNoClinit() throws Exception {
		canary = Canary.ALIVE;

		Class<? extends TestSuper> found = ClassSearcher.forNameSafe(
			"ghidra.util.classfinder.ClassSearcherTest$ClassWithStaticInitializerSideEffects",
			TestSuper.class, getClass().getClassLoader());
		assertNotNull(found);
		Constructor<? extends TestSuper> constructor = found.getConstructor();
		TestSuper instance = constructor.newInstance();
		assertNotNull(instance);
		assertEquals(Canary.DEAD, canary);
	}

	@Test
	public void testForNameSafeNoClinitErr() throws Exception {
		canary = Canary.ALIVE;

		try {
			ClassSearcher.forNameSafe(
				"ghidra.util.classfinder.ClassSearcherTest$ClassWithStaticInitializerSideEffects",
				WrongSuper.class, getClass().getClassLoader());
			fail("Should not have permitted the class");
		}
		catch (ClassCastException e) {
			// pass
		}
		assertEquals(Canary.ALIVE, canary);
	}

	@Test
	public void testSuffixMatcherPlainText() {
		UnaryOperator<String> matcher =
			ClassSearcher.createSuffixMatcher(Set.of("BobPlugin", "Plugin", "Analyzer"));
		assertEquals("Plugin", matcher.apply("BillBobPlugin")); // shortest suffix wins
		assertEquals("Plugin", matcher.apply("Plugin"));
		assertEquals("Analyzer", matcher.apply("FooAnalyzer"));
		assertNull(matcher.apply("PluginFoo"));
		assertNull(matcher.apply("plugin"));
		assertNull(matcher.apply(""));
	}

	@Test
	public void testSuffixMatcherRegex() {
		UnaryOperator<String> matcher =
			ClassSearcher.createSuffixMatcher(Set.of("BobPlugin", "Plugin", "Loader[0-9]+"));
		assertEquals("Plugin", matcher.apply("BillBobPlugin")); // shortest suffix wins
		assertEquals("Loader12", matcher.apply("FooLoader12"));
		assertNull(matcher.apply("FooLoader"));
		assertNull(matcher.apply("PluginFoo"));
	}
}

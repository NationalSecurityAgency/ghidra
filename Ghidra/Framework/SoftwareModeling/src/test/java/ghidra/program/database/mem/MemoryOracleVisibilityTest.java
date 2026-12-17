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
package ghidra.program.database.mem;

import static org.junit.Assert.*;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import org.junit.Test;

/**
 * C10: the LS-1 memory oracle hook ({@code setMappedOracleForTests}) is a test-tree hook. It must
 * stay reachable from this package (the oracle tests call it) but must not be reachable through
 * the public API, so no product source outside {@code ghidra.program.database.mem} can install a
 * Java oracle.
 * <p>
 * C7 then retired the structure half of the hook: {@code setStructureOracleForTests} and the
 * {@code StructureOracle} field it wrote are gone (the product has no Java structure path), so
 * that half is asserted absent rather than package-private.
 * <p>
 * Residual risk (recorded, not fixed by this ruling): reflection with
 * {@code setAccessible(true)} can still reach the declared method. The ruling only guarantees
 * that source-level access from product code is impossible.
 */
public class MemoryOracleVisibilityTest {

	@Test
	public void testMappedOracleHookIsNotPublic() throws Exception {
		assertTestTreeHook(MemoryMapDB.class, "setMappedOracleForTests", boolean.class);
	}

	@Test
	public void testStructureOracleHookIsRetired() {
		assertEquals("C7 retired the product Java structure oracle hook", 0,
			countDeclaredMethodsNamed(MemoryMapDB.class, "setStructureOracleForTests"));
	}

	@Test
	public void testOracleHooksAreAbsentFromThePublicApi() {
		assertNotPublicApi(MemoryMapDB.class, "setMappedOracleForTests", boolean.class);
	}

	private static int countDeclaredMethodsNamed(Class<?> owner, String name) {
		int count = 0;
		for (Method method : owner.getDeclaredMethods()) {
			if (method.getName().equals(name)) {
				count++;
			}
		}
		return count;
	}

	private static void assertTestTreeHook(Class<?> owner, String name, Class<?>... parameterTypes)
			throws Exception {
		Method declared = owner.getDeclaredMethod(name, parameterTypes);
		int modifiers = declared.getModifiers();
		assertFalse(name + " must not be public", Modifier.isPublic(modifiers));
		assertFalse(name + " must not be protected", Modifier.isProtected(modifiers));
		assertFalse(name + " must stay callable from the mem test package",
			Modifier.isPrivate(modifiers));
	}

	private static void assertNotPublicApi(Class<?> owner, String name,
			Class<?>... parameterTypes) {
		try {
			owner.getMethod(name, parameterTypes);
			fail(name + " is a test-tree hook and must not be reachable through the public API");
		}
		catch (NoSuchMethodException expected) {
			// expected: getMethod only answers public members
		}
	}
}

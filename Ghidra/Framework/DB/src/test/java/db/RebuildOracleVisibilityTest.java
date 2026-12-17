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
package db;

import static org.junit.Assert.*;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import org.junit.Test;

/**
 * C10: the A18/D8 rebuild oracle hook is a test-tree hook. It must stay reachable from this
 * package (the oracle tests call it) but must not be reachable through the public API, so no
 * product source outside {@code db} can switch the Java rebuild engine back on.
 * <p>
 * Residual risk (recorded, not fixed by this ruling): reflection with
 * {@code setAccessible(true)} can still reach the declared method. The ruling only guarantees
 * that source-level access from product code is impossible.
 */
public class RebuildOracleVisibilityTest {

	@Test
	public void testRebuildOracleHookIsNotPublic() throws Exception {
		Method declared =
			Table.class.getDeclaredMethod("setRebuildOracleForTests", boolean.class);

		int modifiers = declared.getModifiers();
		assertFalse("the hook must not be public", Modifier.isPublic(modifiers));
		assertFalse("the hook must not be protected", Modifier.isProtected(modifiers));
		assertFalse("the hook must stay callable from the db test package",
			Modifier.isPrivate(modifiers));
		assertTrue("the hook must be static", Modifier.isStatic(modifiers));
	}

	@Test
	public void testRebuildOracleHookIsAbsentFromThePublicApi() {
		try {
			Table.class.getMethod("setRebuildOracleForTests", boolean.class);
			fail("the test-tree hook must not be reachable through the public API");
		}
		catch (NoSuchMethodException expected) {
			// expected: getMethod only answers public members
		}
	}
}

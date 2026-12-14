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
package ghidra.features.bsim.query;

import static org.junit.Assert.*;

import java.util.Properties;

import org.junit.Test;
import org.postgresql.Driver;
// gradle :BSim:test --tests 'ghidra.features.bsim.query.DatabaseNameTest'

public class DatabaseNameTest {
	@Test
	public void testFileNameWithEmbeddedTab() {
		assertThrows(IllegalArgumentException.class,
			() -> new BSimServerInfo("/data/spring\tarchive.mv.db"));
	}

	@Test
	public void testPostgresNameWIthPlusSign() {
		String name = "spring+archive";
		var server = new BSimServerInfo(BSimServerInfo.DBType.postgres, "reader", "localhost",
			5432, name);
		String url = BSimPostgresDBConnectionManager.jdbcUrl(server);
		Properties parsed = Driver.parseURL(url, new Properties());
		assertNotNull(parsed);
		assertEquals(name, parsed.getProperty("PGDBNAME"));
	}
}

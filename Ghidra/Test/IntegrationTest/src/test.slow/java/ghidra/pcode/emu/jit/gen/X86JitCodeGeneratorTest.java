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
package ghidra.pcode.emu.jit.gen;

import static org.junit.Assert.assertEquals;

import java.math.BigInteger;
import java.util.List;
import java.util.Map;

import org.junit.Test;

import ghidra.program.model.lang.LanguageID;

public class X86JitCodeGeneratorTest extends AbstractJitCodeGeneratorTest {

	protected static final LanguageID ID_X8664 = new LanguageID("x86:LE:64:default");

	@Override
	protected LanguageID getLanguageID() {
		return ID_X8664;
	}

	@Test
	public void testX86DIV() throws Exception {
		Translation tr = translateLang(getLanguageID(), 0x00400000, """
				MOV RAX, 0xdeadbeef
				MOV RDX, 0x1234
				MOV RBX, 0x4321
				DIV RBX
				""", Map.of());
		tr.runDecodeErr(0x0040001b);
		BigInteger dividend = new BigInteger("123400000000deadbeef", 16);
		BigInteger divisor = new BigInteger("4321", 16);
		long quotient = dividend.divide(divisor).longValue();
		long remainder = dividend.remainder(divisor).longValue();
		assertEquals(quotient, tr.getLongRegVal("RAX"));
		assertEquals(remainder, tr.getLongRegVal("RDX"));
	}

	private static Case divisionCase(String dividendHigh, String dividendLow, String divisor,
			String quotient, String remainder) {
		return new Case("0x%s:%s / 0x%s".formatted(dividendHigh, dividendLow, divisor), """
				RDX = 0x%s;
				RAX = 0x%s;
				RCX = 0x%s;
				RBX = 0xdeadbeef;
				""".formatted(dividendHigh, dividendLow, divisor),
			List.of(ev("RAX", "0x" + quotient), ev("RDX", "0x" + remainder)));
	}

	@Test
	public void testX86DivRcx() throws Exception {
		Translation tr = translateLang(getLanguageID(), 0x00400000, """
				DIV RCX
				JMP RBX
				""", Map.of());
		runEquivalenceTest(tr, List.of(
			divisionCase("0", "8000000000000000", "3", "2aaaaaaaaaaaaaaa", "2"),
			divisionCase("0", "31fb375de647fa66", "7fffffff", "63f66ebc", "4a3e6922"),
			divisionCase("0", "31fb375de647fa66", "80000000", "63f66ebb", "6647fa66"),
			divisionCase("0", "ffffffffffffffff", "ffffffff", "100000001", "0"),
			divisionCase("1", "0", "80000001", "1fffffffc", "4"),
			divisionCase("2", "0123456789abcdef", "100000000", "201234567", "89abcdef"),
			divisionCase("1234", "fedcba9876543210", "1234567890abcdef",
				"10009", "048d1faf925af4a9"),
			divisionCase("7fffffffffffffff", "ffffffffffffffff", "8000000000000000",
				"ffffffffffffffff", "7fffffffffffffff"),
			divisionCase("1", "0123456789abcdef", "100000000", "101234567", "89abcdef"),
			// The two-leg divisor example from the direct helper tests in GH-10486.
			divisionCase("19d47d46623bf1cd", "7ffac919c1586f13", "d980d5ffba103e1f",
				"1e66dbf007de71a6", "4f67964d378277f9")));
	}

	@Test
	public void testX86IdivRcx() throws Exception {
		Translation tr = translateLang(getLanguageID(), 0x00400000, """
				IDIV RCX
				JMP RBX
				""", Map.of());
		runEquivalenceTest(tr, List.of(
			// -7 / 2
			divisionCase("ffffffffffffffff", "fffffffffffffff9", "2",
				"fffffffffffffffd", "ffffffffffffffff"),
			// (1000000007 * 12345678901234567) / -12345678901234567
			divisionCase("a364c", "995584f8c3bd96b1", "ffd423aba294b479",
				"ffffffffc46535f9", "0"),
			// -(0x31fb375de647fa66 << 20) / 0x80000001
			divisionCase("fffffffffffce04c", "8a219b8059a00000", "80000001",
				"fff9c099144fb5cf", "ffffffffc5504a31"),
			divisionCase("0123456789abcdef", "0123456789abcdef", "0fedcba987654321",
				"1249249249249237", "0fd8fd8fd8fd8fd8")));
	}

	@Test
	public void testX86OffcutJump() throws Exception {
		Translation tr = translateLang(getLanguageID(), 0x00400000, """
				.emit eb ff c0
				CALL 0x0dedbeef
				""".formatted(LONG_CONST), Map.of());
		tr.runDecodeErr(0x0dedbeef);
	}
}

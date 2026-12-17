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
package ghidra.program.database.code;

import static org.junit.Assert.*;

import java.util.*;

import org.apache.commons.lang3.StringUtils;
import org.junit.Ignore;
import org.junit.Test;

import generic.test.AbstractGTest;

public class StringDiffTest {

	@Test
	public void testGetDiffLines_Insert_AtFront() {

		String[] a1 = new String[] { "This", "is", "four", "friends" };
		String[] a2 = new String[] { "Inserted", "This", "is", "four", "friends" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetDiffLines_Insert_AtEnd() {

		String[] a1 = new String[] { "This", "is", "four", "friends" };
		String[] a2 = new String[] { "This", "is", "four", "friends", "Inserted" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetDiffLines_Insert_AtMiddle() {

		String[] a1 = new String[] { "This", "is", "four", "friends" };
		String[] a2 = new String[] { "This", "is", "Inserted", "four", "friends" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetDiffLines_Delete_AtStart() {

		String[] a1 = new String[] { "DELETED", "This", "is", "the", "best" };
		String[] a2 = new String[] { "This", "is", "the", "best" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetDiffLines_Delete_AtEnd() {

		String[] a1 = new String[] { "This", "is", "the", "best", "DELETED" };
		String[] a2 = new String[] { "This", "is", "the", "best" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetDiffLines_Delete_AtMiddle() {

		String[] a1 = new String[] { "This", "is", "DELETED", "the", "best" };
		String[] a2 = new String[] { "This", "is", "the", "best" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetDiffLines_Delete_MultipleDeletes() {

		String[] a1 = new String[] { "This", "is", "DELETED", "the", "best", "DELETED" };
		String[] a2 = new String[] { "This", "is", "the", "best" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetDiffLines_Rearrange_EqualLineLength() {

		// note: this text used to cause an infinite loop bug that tripped when two words were
		//       swapped at some point in the two strings *and* had the same length

		String[] a1 = new String[] { "This", "is", "best", "four", "friends" };
		String[] a2 = new String[] { "This", "is", "four", "best", "friends" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetDiffLines_Rearrange_DifferentLineLength_LongerThanNewSpot() {

		String[] a1 = new String[] { "This", "is", "besties", "four", "friends" };
		String[] a2 = new String[] { "This", "is", "four", "besties", "friends" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetDiffLines_Rearrange_DifferentLineLength_ShorterThanNewSpot() {

		String[] a1 = new String[] { "This", "is", "be", "four", "friends" };
		String[] a2 = new String[] { "This", "is", "four", "be", "friends" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetLineDiffs_Empty() {

		String v1 = "";
		String v2 = "";

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 0);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetLineDiffs_EmptyInitial() {

		String v1 = "";
		String v2 = "This is not empty";

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 0);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testGetLineDiffs_EmptyReplacement() {

		String v1 = "This is not empty";
		String v2 = "";

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 0);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testReplace() {
		String[] a1 = new String[] { "In", "the", "beginning" };
		String[] a2 = new String[] { "There", "was", "vastness" };
		String v1 = StringUtils.join(a1, '\n');
		String v2 = StringUtils.join(a2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testTheBiggness_NoOptimization() throws Exception {

		List<String> bigLines = generateLines(1200);
		List<String> bigLines2 = new ArrayList<>(bigLines);

		bigLines2.set(0, "a new line at 0");
		bigLines2.set(bigLines2.size() - 1, "a new line at length");

		String v1 = StringUtils.join(bigLines, '\n');
		String v2 = StringUtils.join(bigLines2, '\n');

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		assertEquals(1, diffs.length); // 1 diff--completely different, due to size restriction on Lcs
		String restoredV2 = StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs));
		assertEquals(v2, restoredV2);
	}

	@Test
	public void testRestore_PreservesThreeFactoryShapes() {
		StringDiff inserted = StringDiff.textInserted("abc", 4);
		StringDiff restoredInsert = StringDiff.restore("abc", 4, -1);
		assertEquals(inserted, restoredInsert);
		assertEquals(inserted.hashCode(), restoredInsert.hashCode());
		assertEquals("StringDiff: inserted <abc> at 4", restoredInsert.toString());

		StringDiff deleted = StringDiff.textDeleted(2, 9);
		assertNull("deleted text must stay null", deleted.text);
		assertEquals(deleted, StringDiff.restore(null, 2, 9));
		assertEquals("StringDiff: deleted text from 2 to 9", deleted.toString());

		StringDiff replaced = StringDiff.allTextReplaced("xyz");
		assertEquals(replaced, StringDiff.restore("xyz", -1, -1));
		assertEquals("StringDiff: replace with <xyz>", replaced.toString());

		// each component participates in equals
		assertNotEquals(StringDiff.textInserted("abc", 4), StringDiff.textInserted("abd", 4));
		assertNotEquals(StringDiff.textInserted("abc", 4), StringDiff.textInserted("abc", 5));
		assertNotEquals(StringDiff.textDeleted(1, 2), StringDiff.textDeleted(2, 1));
		assertNotEquals(StringDiff.textDeleted(1, 2), StringDiff.restore("", 1, 2));
	}

	@Test
	public void testRestore_EmptyAndNullTextRoundTrip() {
		// empty text is "replace with nothing", not a delete
		StringDiff[] emptyDiffs = StringDiffUtils.getLineDiffs("", "", 0);
		assertEquals("", StringDiffUtils.applyDiffs("", Arrays.asList(emptyDiffs)));
		assertEquals(StringDiff.allTextReplaced(""), StringDiff.restore("", -1, -1));

		StringDiff removed = StringDiff.restore(null, -1, -1);
		assertNull(removed.text);
		assertEquals("", StringDiffUtils.applyDiffs("anything", Arrays.asList(removed)));
	}

	@Test
	public void testRoundTrip_EmptyText() {
		assertRoundTrip("", "");
		assertRoundTrip("", "one line");
		assertRoundTrip("one line", "");
		assertRoundTrip("", "one\nline\n");
		assertRoundTrip("one\nline\n", "");
	}

	@Test
	public void testRoundTrip_SingleLine() {
		assertRoundTrip("alpha", "alpha");
		assertRoundTrip("alpha", "beta");
		assertRoundTrip("alpha", "alpha more");
		assertRoundTrip("alpha more", "alpha");
	}

	@Test
	public void testRoundTrip_MultiLine() {
		assertRoundTrip("a\nb\nc", "a\nb\nc");
		assertRoundTrip("a\nb\nc", "a\nB\nc");
		assertRoundTrip("one\ntwo\nthree\nfour", "zero\none\ntwo\nfour\nfive");
		assertRoundTrip("trailing\nnewline\n", "trailing\nnewline");
		assertRoundTrip("trailing\nnewline", "trailing\nnewline\n");
	}

	@Test
	public void testRoundTrip_DuplicateLines() {
		assertRoundTrip("a\na\na", "a\na");
		assertRoundTrip("a\na", "a\na\na");
		assertRoundTrip("x\ny\nx\ny", "y\nx\ny\nx");
		assertRoundTrip("dup\ndup\nunique\ndup", "dup\nunique\ndup\ndup");
		assertRoundTrip("same\nsame\nsame", "same\nother\nsame\nsame");
	}

	@Test
	public void testRoundTrip_CrlfAndLfOnly() {
		// CRLF content is split on '\n' only, so '\r' stays part of the line text
		assertRoundTrip("a\r\nb\r\nc", "a\r\nB\r\nc");
		assertRoundTrip("a\nb\nc", "a\nB\nc");
	}

	/**
	 * Multi-line deletions are emitted with a start offset taken from the last deleted line,
	 * not the first, so the leading line of a deletion group survives and gets duplicated.
	 * Disabled until the product is fixed; see the report.
	 */
	@Test
	@Ignore("StringDiffUtils.createDelete uses the last line's start offset for a multi line delete")
	public void testRoundTrip_MultiLineReorder() {
		assertRoundTrip("a\nb\nc", "c\nb\na");
	}

	/**
	 * Same delete offset defect, reached by a line terminator change: the last line matches
	 * (both end with the same text) so the two leading lines become one delete group.
	 */
	@Test
	@Ignore("StringDiffUtils.createDelete uses the last line's start offset for a multi line delete")
	public void testRoundTrip_CrlfToLf() {
		assertRoundTrip("a\r\nb\r\nc", "a\nb\nc");
		assertRoundTrip("a\nb\nc", "a\r\nb\r\nc");
	}

	@Test
	public void testRoundTrip_VeryLongLine() {
		String longLine = "x".repeat(20000);
		assertRoundTrip(longLine, longLine + "tail");
		assertRoundTrip(longLine + "\nsecond", longLine + "\nSECOND");
		assertRoundTrip(longLine, "x".repeat(19999) + "y");
	}

	@Test
	public void testGetLineDiffs_DeleteLastLineAbsorbsPreviousNewline() {
		String v1 = "one\ntwo\nthree";
		String v2 = "one\ntwo";

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		assertEquals("only the trailing line is removed", 1, diffs.length);
		// start is backed up over the newline that introduced the last line
		assertEquals(StringDiff.textDeleted(7, 14), diffs[0]);
		assertEquals(v2, StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs)));
	}

	@Test
	public void testGetLineDiffs_InsertLastLineKeepsLeadingNewline() {
		String v1 = "one\ntwo";
		String v2 = "one\ntwo\nthree";

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		assertEquals("only the trailing line is inserted", 1, diffs.length);
		assertEquals(StringDiff.textInserted("\nthree", 7), diffs[0]);
		assertEquals(v2, StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs)));
	}

	@Test
	public void testGetLineDiffs_InsertFirstLineAtZero() {
		String v1 = "a\nb";
		String v2 = "z\na\nb";

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		assertEquals(1, diffs.length);
		assertEquals(StringDiff.textInserted("z\n", 0), diffs[0]);
		assertEquals(v2, StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs)));
	}

	@Test
	public void testGetLineDiffs_DeleteFirstLineAtZero() {
		String v1 = "z\na\nb";
		String v2 = "a\nb";

		StringDiff[] diffs = StringDiffUtils.getLineDiffs(v1, v2, 1);
		assertEquals(1, diffs.length);
		assertEquals(StringDiff.textDeleted(0, 2), diffs[0]);
		assertEquals(v2, StringDiffUtils.applyDiffs(v1, Arrays.asList(diffs)));
	}

	@Test
	public void testApplyDiffs_EmptyListReturnsSameInstance() {
		String v = "unchanged";
		assertSame(v, StringDiffUtils.applyDiffs(v, List.of()));
	}

	@Test
	public void testApplyDiffs_PositionBoundaries() {
		String v = "0123456789";

		// boundary: insert at position 0
		assertEquals("X0123456789",
			StringDiffUtils.applyDiffs(v, List.of(StringDiff.textInserted("X", 0))));
		// boundary: insert at the end of the string
		assertEquals("0123456789X",
			StringDiffUtils.applyDiffs(v, List.of(StringDiff.textInserted("X", 10))));
		// boundary: delete the last character
		assertEquals("012345678",
			StringDiffUtils.applyDiffs(v, List.of(StringDiff.textDeleted(9, 10))));
		// boundary: delete the whole string
		assertEquals("", StringDiffUtils.applyDiffs(v, List.of(StringDiff.textDeleted(0, 10))));
	}

	@Test
	public void testApplyDiffs_OutOfRangePositionIsNotValidated() {
		String v = "0123456789";
		try {
			StringDiffUtils.applyDiffs(v, List.of(StringDiff.textInserted("X", 11)));
			fail("expected the current unchecked substring behaviour");
		}
		catch (IndexOutOfBoundsException e) {
			// pinned: diffs are only valid against the string they were computed from
		}
	}

	@Test
	public void testApplyDiffs_DeleteBeyondEndDropsTail() {
		String v = "0123456789";
		// 'end' past the string length is clamped by the trailing append check
		assertEquals("01",
			StringDiffUtils.applyDiffs(v, List.of(StringDiff.textDeleted(2, 100))));
	}

	private void assertRoundTrip(String v1, String v2) {
		// '1' forces the line based (non all-replace) path
		assertEquals(v2, StringDiffUtils.applyDiffs(v1,
			Arrays.asList(StringDiffUtils.getLineDiffs(v1, v2, 1))));
		// the default MINIMUM_DIFF_SIZE path must reconstruct the same result
		assertEquals(v2, StringDiffUtils.applyDiffs(v1,
			Arrays.asList(StringDiffUtils.getLineDiffs(v1, v2))));
	}


	private List<String> generateLines(int size) {

		List<String> results = new ArrayList<>();
		for (int i = 0; i < size; i++) {
			String random = AbstractGTest.getRandomString(0, 50);
			random = random.replaceAll("\n", "");
			results.add("Line " + (i + 1) + ": " + random);
		}

		return results;
	}
}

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
import static org.junit.Assume.*;

import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Pins the D1 shell-wiring unit 1 skeleton: every newly declared ABI symbol must bind
 * during {@link NativeMemoryView} construction (a missing export makes {@code tryLoad}
 * return null rather than throwing {@code UnsatisfiedLinkError} from the constructor),
 * and every new structure layout constant must match the {@code #[repr(C)]} structs in
 * {@code native/ghidra-native/include/ghidra_native_db.h} field by field.
 */
public class NativeMemoryViewBindingTest {

	private static NativeMemoryView view;

	@BeforeClass
	public static void loadKernel() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("the kernel DLL with the mem ABI is not available", view != null);
	}

	@Test
	public void testAllNewSymbolsBindWithoutUnsatisfiedLinkError() {
		assertNotNull("the constructor must bind every D1 symbol before tryLoad returns",
			view);
	}

	@Test
	public void testStructLayoutConstantsMatchHeader() {
		// GnMemBlockRowV3 (header :2020-2031), 72 bytes, 8-byte aligned.
		assertEquals("GnMemBlockRowV3 size", 72, NativeMemoryView.BLOCK_ROW_V3_BYTES);
		assertEquals("GnMemBlockRowV3 align", 8, NativeMemoryView.BLOCK_ROW_V3_ALIGN);
		assertEquals("name @0", 0, NativeMemoryView.BLOCK_ROW_V3_NAME_OFFSET);
		assertEquals("name_len @8", 8, NativeMemoryView.BLOCK_ROW_V3_NAME_LEN_OFFSET);
		assertEquals("comments @16", 16, NativeMemoryView.BLOCK_ROW_V3_COMMENTS_OFFSET);
		assertEquals("comments_len @24", 24,
			NativeMemoryView.BLOCK_ROW_V3_COMMENTS_LEN_OFFSET);
		assertEquals("source @32", 32, NativeMemoryView.BLOCK_ROW_V3_SOURCE_OFFSET);
		assertEquals("source_len @40", 40, NativeMemoryView.BLOCK_ROW_V3_SOURCE_LEN_OFFSET);
		assertEquals("flags @44", 44, NativeMemoryView.BLOCK_ROW_V3_FLAGS_OFFSET);
		assertEquals("start_addr @48", 48, NativeMemoryView.BLOCK_ROW_V3_START_ADDR_OFFSET);
		assertEquals("length @56", 56, NativeMemoryView.BLOCK_ROW_V3_LENGTH_OFFSET);
		assertEquals("segment @64", 64, NativeMemoryView.BLOCK_ROW_V3_SEGMENT_OFFSET);

		// GnMemSubRowV3 / GnMemSubBlockSpec (header :2033-2049), 48 bytes / 8.
		assertEquals("GnMemSubRowV3 size", 48, NativeMemoryView.SUB_ROW_V3_BYTES);
		assertEquals("GnMemSubRowV3 align", 8, NativeMemoryView.SUB_ROW_V3_ALIGN);
		assertEquals("sub row parent_id @0", 0, NativeMemoryView.SUB_ROW_V3_PARENT_ID_OFFSET);
		assertEquals("sub row kind @8", 8, NativeMemoryView.SUB_ROW_V3_KIND_OFFSET);
		assertEquals("sub row length @16", 16, NativeMemoryView.SUB_ROW_V3_LENGTH_OFFSET);
		assertEquals("sub row start_offset @24", 24,
			NativeMemoryView.SUB_ROW_V3_START_OFFSET_OFFSET);
		assertEquals("sub row data1 @32", 32, NativeMemoryView.SUB_ROW_V3_DATA1_OFFSET);
		assertEquals("sub row data2 @40", 40, NativeMemoryView.SUB_ROW_V3_DATA2_OFFSET);
		assertEquals("GnMemSubBlockSpec size", 48, NativeMemoryView.SUB_BLOCK_SPEC_BYTES);
		assertEquals("GnMemSubBlockSpec align", 8, NativeMemoryView.SUB_BLOCK_SPEC_ALIGN);

		// GnMemBlockDesc (header :2080-2087), 32 bytes / 8.
		assertEquals("GnMemBlockDesc size", 32, NativeMemoryView.BLOCK_DESC_BYTES);
		assertEquals("GnMemBlockDesc align", 8, NativeMemoryView.BLOCK_DESC_ALIGN);
		assertEquals("block_id @0", 0, NativeMemoryView.BLOCK_DESC_BLOCK_ID_OFFSET);
		assertEquals("space_id @4", 4, NativeMemoryView.BLOCK_DESC_SPACE_ID_OFFSET);
		assertEquals("base_offset @8", 8, NativeMemoryView.BLOCK_DESC_BASE_OFFSET_OFFSET);
		assertEquals("length @16", 16, NativeMemoryView.BLOCK_DESC_LENGTH_OFFSET);
		assertEquals("perm @24", 24, NativeMemoryView.BLOCK_DESC_PERM_OFFSET);
		assertEquals("flags @28", 28, NativeMemoryView.BLOCK_DESC_FLAGS_OFFSET);

		// GnMemAddrBlock (header :2090-2101), 48 bytes / 8.
		assertEquals("GnMemAddrBlock size", 48, NativeMemoryView.ADDR_BLOCK_BYTES);
		assertEquals("GnMemAddrBlock align", 8, NativeMemoryView.ADDR_BLOCK_ALIGN);
		assertEquals("found @0", 0, NativeMemoryView.ADDR_BLOCK_FOUND_OFFSET);
		assertEquals("signed_space @1", 1, NativeMemoryView.ADDR_BLOCK_SIGNED_SPACE_OFFSET);
		assertEquals("reserved0 @2", 2, NativeMemoryView.ADDR_BLOCK_RESERVED0_OFFSET);
		assertEquals("block_id @4", 4, NativeMemoryView.ADDR_BLOCK_BLOCK_ID_OFFSET);
		assertEquals("space_id @8", 8, NativeMemoryView.ADDR_BLOCK_SPACE_ID_OFFSET);
		assertEquals("base_offset @16", 16, NativeMemoryView.ADDR_BLOCK_BASE_OFFSET_OFFSET);
		assertEquals("length @24", 24, NativeMemoryView.ADDR_BLOCK_LENGTH_OFFSET);
		assertEquals("block_offset @32", 32, NativeMemoryView.ADDR_BLOCK_BLOCK_OFFSET_OFFSET);
		assertEquals("perm @40", 40, NativeMemoryView.ADDR_BLOCK_PERM_OFFSET);
		assertEquals("flags @44", 44, NativeMemoryView.ADDR_BLOCK_FLAGS_OFFSET);

		// GnMemAddrRange (header :2104-2111), 32 bytes / 8.
		assertEquals("GnMemAddrRange size", 32, NativeMemoryView.ADDR_RANGE_BYTES);
		assertEquals("GnMemAddrRange align", 8, NativeMemoryView.ADDR_RANGE_ALIGN);
		assertEquals("space_id @0", 0, NativeMemoryView.ADDR_RANGE_SPACE_ID_OFFSET);
		assertEquals("reserved @4", 4, NativeMemoryView.ADDR_RANGE_RESERVED_OFFSET);
		assertEquals("lo @8", 8, NativeMemoryView.ADDR_RANGE_LO_OFFSET);
		assertEquals("hi @16", 16, NativeMemoryView.ADDR_RANGE_HI_OFFSET);
		assertEquals("block_count @24", 24, NativeMemoryView.ADDR_RANGE_BLOCK_COUNT_OFFSET);
		assertEquals("reserved1 @28", 28, NativeMemoryView.ADDR_RANGE_RESERVED1_OFFSET);

		// GnCrossReadResult (header :2149-2154), 32 bytes / 8.
		assertEquals("GnCrossReadResult size", 32, NativeMemoryView.CROSS_READ_RESULT_BYTES);
		assertEquals("GnCrossReadResult align", 8, NativeMemoryView.CROSS_READ_RESULT_ALIGN);
		assertEquals("count @0", 0, NativeMemoryView.CROSS_READ_RESULT_COUNT_OFFSET);
		assertEquals("status @8", 8, NativeMemoryView.CROSS_READ_RESULT_STATUS_OFFSET);
		assertEquals("reserved @12", 12, NativeMemoryView.CROSS_READ_RESULT_RESERVED_OFFSET);
		assertEquals("end_addr @24", 24, NativeMemoryView.CROSS_READ_RESULT_END_ADDR_OFFSET);

		// GnMemStructOp (header :2272-2281), 32 bytes / 8.
		assertEquals("GnMemStructOp size", 32, NativeMemoryView.STRUCT_OP_BYTES);
		assertEquals("GnMemStructOp align", 8, NativeMemoryView.STRUCT_OP_ALIGN);
		assertEquals("kind @0", 0, NativeMemoryView.STRUCT_OP_KIND_OFFSET);
		assertEquals("block_id @4", 4, NativeMemoryView.STRUCT_OP_BLOCK_ID_OFFSET);
		assertEquals("other_block_id @8", 8, NativeMemoryView.STRUCT_OP_OTHER_BLOCK_ID_OFFSET);
		assertEquals("split_offset @16", 16, NativeMemoryView.STRUCT_OP_SPLIT_OFFSET_OFFSET);
		assertEquals("initial_value @24", 24,
			NativeMemoryView.STRUCT_OP_INITIAL_VALUE_OFFSET);
		assertEquals("space_flags @25", 25, NativeMemoryView.STRUCT_OP_SPACE_FLAGS_OFFSET);

		// GnMemStructMutation (header :2284-2295), 48 bytes / 8.
		assertEquals("GnMemStructMutation size", 48, NativeMemoryView.STRUCT_MUTATION_BYTES);
		assertEquals("GnMemStructMutation align", 8, NativeMemoryView.STRUCT_MUTATION_ALIGN);
		assertEquals("op @0", 0, NativeMemoryView.STRUCT_MUTATION_OP_OFFSET);
		assertEquals("key_kind @4", 4, NativeMemoryView.STRUCT_MUTATION_KEY_KIND_OFFSET);
		assertEquals("table @8", 8, NativeMemoryView.STRUCT_MUTATION_TABLE_OFFSET);
		assertEquals("block_id @12", 12, NativeMemoryView.STRUCT_MUTATION_BLOCK_ID_OFFSET);
		assertEquals("chain_id @16", 16, NativeMemoryView.STRUCT_MUTATION_CHAIN_ID_OFFSET);
		assertEquals("key @24", 24, NativeMemoryView.STRUCT_MUTATION_KEY_OFFSET);
		assertEquals("byte_len @32", 32, NativeMemoryView.STRUCT_MUTATION_BYTE_LEN_OFFSET);
		assertEquals("fill @40", 40, NativeMemoryView.STRUCT_MUTATION_FILL_OFFSET);

		// GnMemStructEvent (header :2298-2305), 32 bytes / 8.
		assertEquals("GnMemStructEvent size", 32, NativeMemoryView.STRUCT_EVENT_BYTES);
		assertEquals("GnMemStructEvent align", 8, NativeMemoryView.STRUCT_EVENT_ALIGN);
		assertEquals("kind @0", 0, NativeMemoryView.STRUCT_EVENT_KIND_OFFSET);
		assertEquals("block_id @4", 4, NativeMemoryView.STRUCT_EVENT_BLOCK_ID_OFFSET);
		assertEquals("other_block_id @8", 8, NativeMemoryView.STRUCT_EVENT_OTHER_BLOCK_ID_OFFSET);
		assertEquals("start @16", 16, NativeMemoryView.STRUCT_EVENT_START_OFFSET);
		assertEquals("length @24", 24, NativeMemoryView.STRUCT_EVENT_LENGTH_OFFSET);

		// GnMemStructResult (header :2310-2322), 48 bytes / 8.
		assertEquals("GnMemStructResult size", 48, NativeMemoryView.STRUCT_RESULT_BYTES);
		assertEquals("GnMemStructResult align", 8, NativeMemoryView.STRUCT_RESULT_ALIGN);
		assertEquals("plan @0", 0, NativeMemoryView.STRUCT_RESULT_PLAN_OFFSET);
		assertEquals("mutations @8", 8, NativeMemoryView.STRUCT_RESULT_MUTATIONS_OFFSET);
		assertEquals("events @16", 16, NativeMemoryView.STRUCT_RESULT_EVENTS_OFFSET);
		assertEquals("mutation_count @24", 24,
			NativeMemoryView.STRUCT_RESULT_MUTATION_COUNT_OFFSET);
		assertEquals("event_count @28", 28, NativeMemoryView.STRUCT_RESULT_EVENT_COUNT_OFFSET);
		assertEquals("mirror_action @32", 32,
			NativeMemoryView.STRUCT_RESULT_MIRROR_ACTION_OFFSET);
		assertEquals("rebuild @33", 33, NativeMemoryView.STRUCT_RESULT_REBUILD_OFFSET);
		assertEquals("state @34", 34, NativeMemoryView.STRUCT_RESULT_STATE_OFFSET);
		assertEquals("new_block_id @40", 40, NativeMemoryView.STRUCT_RESULT_NEW_BLOCK_ID_OFFSET);
		assertEquals("needed_keys @44", 44, NativeMemoryView.STRUCT_RESULT_NEEDED_KEYS_OFFSET);

		// GnMemStructBlockReq (header :2326-2332), 96 bytes / 8.
		assertEquals("GnMemStructBlockReq size", 96, NativeMemoryView.STRUCT_BLOCK_REQ_BYTES);
		assertEquals("GnMemStructBlockReq align", 8, NativeMemoryView.STRUCT_BLOCK_REQ_ALIGN);
		assertEquals("block_id @0", 0, NativeMemoryView.STRUCT_BLOCK_REQ_BLOCK_ID_OFFSET);
		assertEquals("sub_count @4", 4, NativeMemoryView.STRUCT_BLOCK_REQ_SUB_COUNT_OFFSET);
		assertEquals("row @8", 8, NativeMemoryView.STRUCT_BLOCK_REQ_ROW_OFFSET);
		assertEquals("subs @80", 80, NativeMemoryView.STRUCT_BLOCK_REQ_SUBS_OFFSET);
		assertEquals("sub_keys @88", 88, NativeMemoryView.STRUCT_BLOCK_REQ_SUB_KEYS_OFFSET);

		// GnMemStructPlanRequest (header :2336-2347), 96 bytes / 8.
		assertEquals("GnMemStructPlanRequest size", 96,
			NativeMemoryView.STRUCT_PLAN_REQUEST_BYTES);
		assertEquals("GnMemStructPlanRequest align", 8,
			NativeMemoryView.STRUCT_PLAN_REQUEST_ALIGN);
		assertEquals("op @0", 0, NativeMemoryView.STRUCT_PLAN_REQUEST_OP_OFFSET);
		assertEquals("blocks_table @32", 32,
			NativeMemoryView.STRUCT_PLAN_REQUEST_BLOCKS_TABLE_OFFSET);
		assertEquals("subs_table @40", 40,
			NativeMemoryView.STRUCT_PLAN_REQUEST_SUBS_TABLE_OFFSET);
		assertEquals("main @48", 48, NativeMemoryView.STRUCT_PLAN_REQUEST_MAIN_OFFSET);
		assertEquals("other @56", 56, NativeMemoryView.STRUCT_PLAN_REQUEST_OTHER_OFFSET);
		assertEquals("block_keys @64", 64,
			NativeMemoryView.STRUCT_PLAN_REQUEST_BLOCK_KEYS_OFFSET);
		assertEquals("block_key_count @72", 72,
			NativeMemoryView.STRUCT_PLAN_REQUEST_BLOCK_KEY_COUNT_OFFSET);
		assertEquals("sub_key_count @76", 76,
			NativeMemoryView.STRUCT_PLAN_REQUEST_SUB_KEY_COUNT_OFFSET);
		assertEquals("sub_keys @80", 80, NativeMemoryView.STRUCT_PLAN_REQUEST_SUB_KEYS_OFFSET);
		assertEquals("gbyte @88", 88, NativeMemoryView.STRUCT_PLAN_REQUEST_GBYTE_OFFSET);

		// GnMemFileBytesChain (header :2380-2385), 24 bytes / 8.
		assertEquals("GnMemFileBytesChain size", 24,
			NativeMemoryView.FILE_BYTES_CHAIN_BYTES);
		assertEquals("GnMemFileBytesChain align", 8,
			NativeMemoryView.FILE_BYTES_CHAIN_ALIGN);
		assertEquals("layer @0", 0, NativeMemoryView.FILE_BYTES_CHAIN_LAYER_OFFSET);
		assertEquals("original_chain_id @4", 4,
			NativeMemoryView.FILE_BYTES_CHAIN_ORIGINAL_CHAIN_ID_OFFSET);
		assertEquals("layered_chain_id @8", 8,
			NativeMemoryView.FILE_BYTES_CHAIN_LAYERED_CHAIN_ID_OFFSET);
		assertEquals("layer_size @16", 16, NativeMemoryView.FILE_BYTES_CHAIN_LAYER_SIZE_OFFSET);
	}
}

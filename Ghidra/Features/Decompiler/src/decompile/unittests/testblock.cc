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
#include "block.hh"
#include "test.hh"

namespace ghidra {

// std::sort requires that no block compares less than itself. Index 0 marks the entry block.
TEST(block_finalorder_irreflexive) {
  FlowBlock entry;
  ASSERT_EQUALS(entry.getIndex(),0);
  ASSERT(!FlowBlock::compareFinalOrder(&entry,&entry));
}

TEST(block_finalorder_entry_first) {
  BlockGraph graph;
  FlowBlock *entry = graph.newBlock();
  FlowBlock *exit = graph.newBlock();
  graph.addEdge(entry,exit);
  vector<FlowBlock *> rootlist;
  graph.structureLoops(rootlist);	// Assigns the block indices
  ASSERT_EQUALS(entry->getIndex(),0);
  ASSERT(FlowBlock::compareFinalOrder(entry,exit));
  ASSERT(!FlowBlock::compareFinalOrder(exit,entry));
}

} // End namespace ghidra

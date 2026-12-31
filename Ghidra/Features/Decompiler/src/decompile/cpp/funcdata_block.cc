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
#include "funcdata.hh"
#include "flow.hh"

namespace ghidra {

// Funcdata members pertaining directly to blocks

/// A description of each block in the current structure hierarchy is
/// printed to stream.  This is suitable for a console mode or debug view
/// of the state of control-flow structuring at any point during analysis.
/// \param s is the output stream
void Funcdata::printBlockTree(ostream &s) const

{
  if (sblocks.getSize() != 0)
    sblocks.printTree(s,0);
}

void Funcdata::clearBlocks(void)

{
  bblocks.clear();
  sblocks.clear();
}

/// Any override information is preserved.
void Funcdata::clearJumpTables(void)

{
  vector<JumpTable *> remain;
  vector<JumpTable *>::iterator iter;

  for(iter=jumpvec.begin();iter!=jumpvec.end();++iter) {
    JumpTable *jt = *iter;
    if (jt->isOverride()) {
      jt->clear();		// Clear out any derived data
      remain.push_back(jt);	// Keep the override itself
    }
    else
      delete jt;
  }

  jumpvec = remain;
}

/// The JumpTable object is freed, and the associated BRANCHIND is no longer marked
/// as a \e switch point.
/// \param jt is the given JumpTable object
void Funcdata::removeJumpTable(JumpTable *jt)

{
  vector<JumpTable *> remain;
  vector<JumpTable *>::iterator iter;
  
  for(iter=jumpvec.begin();iter!=jumpvec.end();++iter)
    if ((*iter) != jt)
      remain.push_back(*iter);
  PcodeOp *op = jt->getIndirectOp();
  delete jt;
  if (op != (PcodeOp *)0)
    op->getParent()->clearFlag(FlowBlock::f_switch_out);
  jumpvec = remain;
}

/// The replacement has the same address and size as the given Varnode but can optionally turned into a new \e unique.
/// We assume the given Varnode will be destroyed but that it may already be merged into a HighVariable.
/// If a HighVariable exists, the given Varnode is removed and the replacement is added.
/// \param origvn is the given Varnode to be replaced
/// \param makeUnique is \b true if the replacement should be a new \e unique
/// \return the new replacement Varnode
Varnode *Funcdata::createReplaceVarnode(Varnode *origvn,bool makeUnique)

{
  Varnode *replacevn;
  if (makeUnique)
    replacevn = newUnique(origvn->getSize(),origvn->getType());
  else
    replacevn = newVarnode(origvn->getSize(),origvn->getAddr(),origvn->getType());
  if (isHighOn()) {
    origvn->replaceInHigh(replacevn);
    replacevn->setExplicit();
  }
  return replacevn;
}

/// Assuming the given basic block is being removed, force any Varnode defined by
/// a MULTIEQUAL in the block to be defined in the output block instead. This is used
/// as part of the basic block removal process to patch up data-flow.
/// \param bb is the given basic block
void Funcdata::pushMultiequals(BlockBasic *bb)

{
  BlockBasic *outblock;
  PcodeOp *origop,*replaceop;
  Varnode *origvn,*replacevn;
  list<PcodeOp *>::iterator iter;
  list<PcodeOp *>::const_iterator citer;

  if (bb->sizeOut()==0) return;
  if (bb->sizeOut()>1)
    warningHeader("push_multiequal on block with multiple outputs");
  outblock = (BlockBasic *) bb->getOut(0); // Take first output block. If this is a
				// donothing block, it is the only output block
  int4 outblock_ind = bb->getOutRevIndex(0);
  for(iter=bb->beginOp();iter!=bb->endOp();++iter) {
    origop = *iter;
    if (origop->code() != CPUI_MULTIEQUAL) continue;
    origvn = origop->getOut();
    if (origvn->hasNoDescend()) continue;
    bool needreplace = false;
    bool neednewunique = false;
    for(citer=origvn->beginDescend();citer!=origvn->endDescend();++citer) {
      PcodeOp *op = *citer;
      if ((op->code()==CPUI_MULTIEQUAL)&&(op->getParent()==outblock)) {
	bool deadEdge = true;	// Check for reference to origvn NOT thru the dead edge
	for(int4 i=0;i<op->numInput();++i) {
	  if (i == outblock_ind) continue;	// Not going thru dead edge
	  if (op->getIn(i) == origvn) {		// Reference to origvn
	    deadEdge = false;
	    break;
	  }
	}
	if (deadEdge) {
	  if ((origvn->getAddr() == op->getOut()->getAddr())&&origvn->isAddrTied())
	  // If origvn is addrtied and feeds into a MULTIEQUAL at same address in outblock
	  // Then any use of origvn beyond outblock that did not go thru this MULTIEQUAL must have
	  // propagated through some other register.  So we make the new MULTIEQUAL write to a unique register
	    neednewunique = true;
	  continue;
	}
      }
      needreplace = true;
      break;
    }
    if (!needreplace) continue;
				// Construct artificial MULTIEQUAL
    replacevn = createReplaceVarnode(origvn, neednewunique);
    vector<Varnode *> branches;
    for(int4 i=0;i<outblock->sizeIn();++i) {
      if (outblock->getIn(i) == bb)
	branches.push_back(origvn);
      else
	branches.push_back( replacevn );

      // In this situation there are other blocks "beyond" outblock which read
      // origvn defined in bb, but there are other blocks falling into outblock
      // Assuming the only out of bb is outblock, all heritages of origvn must
      // come through outblock.  Thus any alternate ins to outblock must be
      // dominated by bb.  So the artificial MULTIEQUAL we construct must have
      // all inputs be origvn
    }
    replaceop = newOp(branches.size(),outblock->getStart());
    opSetOpcode(replaceop,CPUI_MULTIEQUAL);
    opSetOutput(replaceop,replacevn);
    opSetAllInput(replaceop,branches);
    opInsertBegin(replaceop,outblock);

    // Replace obsolete origvn with replacevn
    int4 i;
    list<PcodeOp *>::iterator titer = origvn->descend.begin();
    while(titer != origvn->descend.end()) {
      PcodeOp *op = *titer++;
      for(i=0;i<op->numInput();++i) {
	if (op->getIn(i) != origvn)
	  continue;
	if (i == outblock_ind && op->getParent() == outblock && op->code() == CPUI_MULTIEQUAL) {
	  continue;
	}
	opSetInput(op,replacevn,i);
	break;
      }
    }
  }
}

/// If the MULTIEQUAL has no inputs, presumably the basic block is unreachable, so we treat
/// the p-code op as a COPY from a new input Varnode. If there is 1 input, the MULTIEQUAL
/// is transformed directly into a COPY.
/// \param op is the given MULTIEQUAL
void Funcdata::opZeroMulti(PcodeOp *op)

{
  if (op->numInput()==0) {	// If no branches left
    opInsertInput(op,newVarnode(op->getOut()->getSize(),op->getOut()->getAddr()),0);
    setInputVarnode(op->getIn(0));	// Then this is an input
    opSetOpcode(op,CPUI_COPY);
  }
  else if (op->numInput()==1)
    opSetOpcode(op,CPUI_COPY);
}

/// \brief Remove an outgoing branch of the given basic block
///
/// MULTIEQUAL p-code ops (in other blocks) that take inputs from the outgoing branch
/// are patched appropriately.
/// \param bb is the given basic block
/// \param num is the index of the outgoing edge to remove
void Funcdata::branchRemoveInternal(BlockBasic *bb,int4 num)

{
  BlockBasic *bbout;
  list<PcodeOp *>::iterator iter;
  PcodeOp *op;
  int4 blocknum;
  
  if (bb->sizeOut() == 2)	// If there is no decision left
    opDestroy(bb->lastOp());	// Remove the branch instruction

  bbout = (BlockBasic *) bb->getOut(num);
  blocknum = bbout->getInIndex(bb);
  bblocks.removeEdge(bb,bbout); // Sever (one) connection between bb and bbout
  for(iter=bbout->beginOp();iter!=bbout->endOp();++iter) {
    op = *iter;
    if (op->code() != CPUI_MULTIEQUAL) break;
    opRemoveInput(op,blocknum);
    opZeroMulti(op);
  }
}

/// The edge is removed from control-flow and affected MULTIEQUAL ops are adjusted.
/// \param bb is the basic block
/// \param num is the index of the out edge to remove
void Funcdata::removeBranch(BlockBasic *bb,int4 num)

{
  branchRemoveInternal(bb,num);
  structureReset();
}

/// \brief Check if given Varnode has any descendants in a dead block
///
/// Assuming a basic block is marked \e dead, return \b true if any PcodeOp reading
/// the Varnode is in the dead block.
/// \param vn is the given Varnode
/// \return \b true if the Varnode is read in the dead block
bool Funcdata::descendantsOutside(Varnode *vn)

{
  list<PcodeOp *>::const_iterator iter;

  for(iter=vn->beginDescend();iter!=vn->endDescend();++iter)
    if (!(*iter)->getParent()->isDead()) return true;
  return false;
}

/// \brief Remove an active basic block from the function
///
/// PcodeOps in the block are deleted.  Data-flow and control-flow are otherwise
/// patched up. Most of the work is patching up MULTIEQUALs and other remaining
/// references to Varnodes flowing through the block to be removed.
///
/// If descendant Varnodes are stranded by removing the block, either an exception is
/// thrown, or optionally, the descendant Varnodes can be replaced with constants and
/// a warning is printed.
/// \param bb is the given basic block
/// \param unreachable is \b true if the caller wants a warning for stranded Varnodes
void Funcdata::blockRemoveInternal(BlockBasic *bb,bool unreachable)

{
  BlockBasic *bbout;
  Varnode *deadvn;
  PcodeOp *op,*deadop;
  list<PcodeOp *>::iterator iter;
  int4 i,j,blocknum;
  bool desc_warning;

  op = bb->lastOp();
  if ((op != (PcodeOp *)0)&&(op->code() == CPUI_BRANCHIND)) {
    JumpTable *jt = findJumpTable(op);
    if (jt != (JumpTable *)0)
      removeJumpTable(jt);
  }
  if (!unreachable) {
    pushMultiequals(bb);	// Make sure data flow is preserved

    for(i=0;i<bb->sizeOut();++i) {
      bbout = (BlockBasic *) bb->getOut(i);
      if (bbout->isDead()) continue;
      blocknum = bbout->getInIndex(bb); // Get index of bb into bbout
      for(iter=bbout->beginOp();iter!=bbout->endOp();++iter) {
	op = *iter;
	if (op->code() != CPUI_MULTIEQUAL) continue;
	deadvn = op->getIn(blocknum);
	opRemoveInput(op,blocknum);	// Remove the deleted blocks branch
	deadop = deadvn->getDef();
	if ((deadvn->isWritten())&&(deadop->code()==CPUI_MULTIEQUAL)&&(deadop->getParent()==bb)) {
	  // Append new branches
	  for(j=0;j<bb->sizeIn();++j)
	    opInsertInput(op,deadop->getIn(j),op->numInput());
	}
	else {
	  for(j=0;j<bb->sizeIn();++j)
	    opInsertInput(op,deadvn,op->numInput()); // Otherwise make copies
	}
	opZeroMulti(op);
      }
    }
  }
  bblocks.removeFromFlow(bb);

  desc_warning = false;
  iter = bb->beginOp();
  while(iter!=bb->endOp()) {	// Finally remove all the ops
    op = *iter;
    if (op->isAssignment()) {	// op still has some descendants
      deadvn = op->getOut();
      if (unreachable) {
	bool undef = descend2Undef(deadvn);
	if (undef&&(!desc_warning))  { // Mark descendants as undefined
	  warningHeader("Creating undefined varnodes in (possibly) reachable block");
	  desc_warning = true;	// Print the warning only once
	}
      }
      if (descendantsOutside(deadvn)) // If any descendants outside of bb
	throw LowlevelError("Deleting op with descendants\n");
    }
    if (op->isCall())
      deleteCallSpecs(op);
    iter++;			// Increment iterator before unlinking
    opDestroy(op);		// No longer has descendants
  }
  bblocks.removeBlock(bb);	// Remove the block altogether
}

/// The block must contain only \e marker operations (MULTIEQUAL) and possibly a single
/// unconditional branch operation. The block and its PcodeOps are completely removed from
/// the current control-flow and data-flow.  This forces a reset of the control-flow structuring
/// hierarchy.
/// \param bb is the given basic block
void Funcdata::removeDoNothingBlock(BlockBasic *bb)

{
  if (bb->sizeOut()>1)
    throw LowlevelError("Cannot delete a reachable block unless it has 1 out or less");

  bb->setDead();
  blockRemoveInternal(bb,false);
  structureReset();		// Delete any structure we had before
}

/// \brief Remove any unreachable basic blocks
///
/// A quick check for unreachable blocks can optionally be made, otherwise
/// the cached state is checked via hasUnreachableBlocks(), which is turned on
/// during analysis by calling the structureReset() method.
/// \param issuewarning is \b true if warning comments are desired
/// \param checkexistence is \b true to force an active search for unreachable blocks
/// \return \b true if unreachable blocks were actually found and removed
bool Funcdata::removeUnreachableBlocks(bool issuewarning,bool checkexistence)

{
  vector<FlowBlock *> list;
  uint4 i;

  if (checkexistence) { // Quick check for the existence of unreachable blocks
    for(i=0;i<bblocks.getSize();++i) {
      FlowBlock *blk = bblocks.getBlock(i);
      if (blk->isEntryPoint()) continue; // Don't remove starting component
      if (blk->getImmedDom() == (FlowBlock *)0) break;
    }
    if (i==bblocks.getSize()) return false;
  }
  else if (!hasUnreachableBlocks())		// Use cached check
    return false;

  // There must be at least one unreachable block if we reach here

  for(i=0;i<bblocks.getSize();++i) // Find entry point
    if (bblocks.getBlock(i)->isEntryPoint()) break;
  bblocks.collectReachable(list,bblocks.getBlock(i),true); // Collect (un)reachable blocks

  for(i=0;i<list.size();++i) {
    BlockBasic *bb = (BlockBasic *)list[i];
    bb->setDead();
    if (issuewarning && !bb->isHidden()) {
      ostringstream s;
      s << "Removing unreachable block (";
      s << bb->getStart().getSpace()->getName();
      s << ',';
      bb->getStart().printRaw(s);
      s << ')';
      warningHeader(s.str());
    }
  }
  for(i=0;i<list.size();++i) {
    BlockBasic *bb = (BlockBasic *)list[i];
    while(bb->sizeOut() > 0)
      branchRemoveInternal(bb,0);
  }
  for(i=0;i<list.size();++i) {
    BlockBasic *bb = (BlockBasic *)list[i];
    blockRemoveInternal(bb,true);
  }
  structureReset();
  return true;
}

/// \brief Move a control-flow edge from one block to another
///
/// This is intended for eliminating switch guard artifacts. The edge
/// must be for a conditional jump and must be moved to a block hosting
/// multiple out edges for a BRANCHIND.
/// \param bb is the basic block out of which the edge to move flows
/// \param slot is the index of the (out) edge
/// \param bbnew is the basic block where the edge should get moved to
void Funcdata::pushBranch(BlockBasic *bb,int4 slot,BlockBasic *bbnew)

{
  PcodeOp *cbranch = bb->lastOp();
  if ((cbranch->code() != CPUI_CBRANCH)||(bb->sizeOut() != 2))
    throw LowlevelError("Cannot push non-conditional edge");
  PcodeOp *indop = bbnew->lastOp();
  if (indop->code() != CPUI_BRANCHIND)
    throw LowlevelError("Can only push branch into indirect jump");

  // Turn the conditional branch into a branch
  opRemoveInput(cbranch,1);	// Remove the conditional variable
  opSetOpcode(cbranch,CPUI_BRANCH);
  bblocks.moveOutEdge(bb,slot,bbnew);
  // No change needs to be made to the indirect branch
  // we assume it handles its new branch implicitly
  structureReset();
}

/// Look up the jump-table object with the matching PcodeOp address, then
/// attach the given PcodeOp to it.
/// \param op is the given BRANCHIND PcodeOp
/// \return the matching jump-table object or NULL
JumpTable *Funcdata::linkJumpTable(PcodeOp *op)

{
  vector<JumpTable *>::iterator iter;
  JumpTable *jt;

  for(iter=jumpvec.begin();iter!=jumpvec.end();++iter) {
    jt = *iter;
    if (jt->getOpAddress() == op->getAddr()) {
      jt->setIndirectOp(op);
      return jt;
    }
  }
  return (JumpTable *)0;
}

/// Look up the jump-table object with the matching PcodeOp address
/// \param op is the given BRANCHIND PcodeOp
/// \return the matching jump-table object or NULL
JumpTable *Funcdata::findJumpTable(const PcodeOp *op) const

{
  vector<JumpTable *>::const_iterator iter;
  JumpTable *jt;

  for(iter=jumpvec.begin();iter!=jumpvec.end();++iter) {
    jt = *iter;
    if (jt->getOpAddress() == op->getAddr()) return jt;
  }
  return (JumpTable *)0;
}

/// The given address must have a BRANCHIND op attached to it.
/// This is suitable for installing an override and must be called before
/// flow has been traced.
/// \param addr is the given Address
/// \return the new jump-table object
JumpTable *Funcdata::installJumpTable(const Address &addr)

{
  if (isProcStarted())
    throw LowlevelError("Cannot install jumptable if flow is already traced");
  for(int4 i=0;i<jumpvec.size();++i) {
    JumpTable *jt = jumpvec[i];
    if (jt->getOpAddress() == addr)
      throw LowlevelError("Trying to install over existing jumptable");
  }
  JumpTable *newjt = new JumpTable(addr);
  jumpvec.push_back(newjt);
  return newjt;
}

/// \brief Recover a jump-table for a given BRANCHIND using existing flow information
///
/// A partial function (copy) is built using the flow info. Simplification is performed on the
/// partial function (using the "jumptable" strategy), then destination addresses of the
/// branch are recovered by examining the simplified data-flow. The jump-table object
/// is populated with the recovered addresses.  A code indicating success or the type of
/// failure is returned.
///
/// \param partial is a function object for caching analysis
/// \param jt is the jump-table object to populate
/// \param op is the BRANCHIND p-code op to analyze
/// \param flow is the existing flow information
/// \return the success/failure code
JumpTable::RecoveryMode Funcdata::stageJumpTable(Funcdata &partial,JumpTable *jt,PcodeOp *op,FlowInfo *flow)

{
  jt->incrementRecoveryCount();
  if (!partial.isJumptableRecoveryOn()) {
    // Do full analysis on the table if we haven't before
    partial.flags |= jumptablerecovery_on; // Mark that this Funcdata object is dedicated to jumptable recovery
    partial.truncatedFlow(this,flow);

    string oldactname = glb->allacts.getCurrentName(); // Save off old action
    try {
      glb->allacts.setCurrent("jumptable");
#ifdef OPACTION_DEBUG
      if (jtcallback != (void (*)(Funcdata &orig,Funcdata &fd))0)
	(*jtcallback)(*this,partial);  // Alternative reset/perform
      else {
#endif
      glb->allacts.getCurrent()->reset( partial );
      glb->allacts.getCurrent()->perform( partial ); // Simplify the partial function
#ifdef OPACTION_DEBUG
      }
#endif
      glb->allacts.setCurrent(oldactname); // Restore old action
    }
    catch(LowlevelError &err) {
      glb->allacts.setCurrent(oldactname);
      warning(err.explain,op->getAddr());
      return JumpTable::fail_normal;
    }
  }
  PcodeOp *partop = partial.findOp(op->getSeqNum());

  if (partop==(PcodeOp *)0 || partop->code() != CPUI_BRANCHIND || partop->getAddr() != op->getAddr())
    throw LowlevelError("Error recovering jumptable: Bad partial clone");
  if (partop->isDead())	// Indirectop we were trying to recover was eliminated as dead code (unreachable)
    return JumpTable::success;			// Return jumptable as

  // Test if the branch target is copied from the return address.
  if (testForReturnAddress(partop->getIn(0)))
    return JumpTable::fail_return;		// Return special failure code.  Switch would not recover anyway.

  try {
    jt->setLoadCollect(flow->doesJumpRecord());
    jt->setIndirectOp(partop);
    if (jt->isPartial())
      jt->recoverMultistage(&partial);
    else
      jt->recoverAddresses(&partial); // Analyze partial to recover jumptable addresses
  }
  catch(JumptableThunkError &err) {		// Thrown by recoverAddresses
    return JumpTable::fail_thunk;
  }
  catch(LowlevelError &err) {
    warning(err.explain,op->getAddr());
    return JumpTable::fail_normal;
  }
  return JumpTable::success;
}

/// Backtrack from the BRANCHIND, looking for ops that might affect the destination.
/// If a CALLOTHER, which is not injected/inlined in some way, is in the flow path of
/// the destination calculation, we know the jump-table analysis will fail and the failure mode is returned.
/// \param op is the BRANCHIND op
/// \return \b success if there is no early failure, or the failure mode otherwise
JumpTable::RecoveryMode Funcdata::earlyJumpTableFail(PcodeOp *op)

{
  Varnode *vn = op->getIn(0);
  list<PcodeOp *>::const_iterator iter = op->insertiter;
  list<PcodeOp *>::const_iterator startiter = beginOpDead();
  int4 countMax = 8;
  while(iter != startiter) {
    if (vn->getSize() == 1) return JumpTable::success;
    countMax -= 1;
    if (countMax < 0) return JumpTable::success;	// Don't iterate too many times
    --iter;
    op = *iter;
    Varnode *outvn = op->getOut();
    bool outhit = false;
    if (outvn != (Varnode *)0)
      outhit = vn->intersects(*outvn);
    if (op->getEvalType() == PcodeOp::special) {
      if (op->isCall()) {
	OpCode opc = op->code();
	if (opc == CPUI_CALLOTHER) {
	  int4 id = (int4)op->getIn(0)->getOffset();
	  uint4 userOpType = glb->userops.getOp(id)->getType();
	  if (userOpType == UserPcodeOp::injected)
	    return JumpTable::success;	// Don't try to back track through injection
	  if (userOpType == UserPcodeOp::jumpassist)
	    return JumpTable::success;
	  if (userOpType == UserPcodeOp::segment)
	    return JumpTable::success;
	  if (outhit)
	    return JumpTable::fail_callother;	// Address formed via uninjected CALLOTHER, analysis will fail
	  // Assume CALLOTHER will not interfere with address and continue backtracking
	}
	else {
	  // CALL or CALLIND - Output has not been established yet
	  return JumpTable::success;	// Don't try to back track through CALL
	}
      }
      else if (op->isBranch())
	return JumpTable::success;	// Don't try to back track further
      else {
	if (op->code() == CPUI_STORE) return JumpTable::success;	// Don't try to back track through STORE
	if (outhit)
	  return JumpTable::success;	// Some special op (CPOOLREF, NEW, etc) generates address, don't assume failure
	// Assume special will not interfere with address and continue backtracking
      }
    }
    else if (op->getEvalType() == PcodeOp::unary) {
      if (outhit) {
	Varnode *invn = op->getIn(0);
	if (invn->getSize() != vn->getSize()) return JumpTable::success;
	vn = invn;		// Treat input as address
      }
      // Continue backtracking
    }
    else if (op->getEvalType() == PcodeOp::binary) {
      if (outhit) {
	OpCode opc = op->code();
	if (opc != CPUI_INT_ADD && opc != CPUI_INT_SUB && opc != CPUI_INT_XOR)
	  return JumpTable::success;
	if (!op->getIn(1)->isConstant()) return JumpTable::success;	// Don't back-track thru binary op, don't assume failure
	Varnode *invn = op->getIn(0);
	if (invn->getSize() != vn->getSize()) return JumpTable::success;
	vn = invn;		// Treat input as address
      }
      // Continue backtracking
    }
    else {
      if (outhit)
	return JumpTable::success;
    }
  }
  return JumpTable::success;
}

/// \brief Recover control-flow destinations for a BRANCHIND
///
/// If an existing and complete JumpTable exists for the BRANCHIND, it is returned immediately.
/// Otherwise an attempt is made to analyze the current partial function and recover the set of destination
/// addresses, which if successful will be returned as a new JumpTable object.
/// \param partial is the Funcdata copy to perform analysis on if necessary
/// \param op is the given BRANCHIND PcodeOp
/// \param flow is current flow information for \b this function
/// \param mode will hold the final success/failure code
/// \return the recovered JumpTable or NULL if there was no success
JumpTable *Funcdata::recoverJumpTable(Funcdata &partial,PcodeOp *op,FlowInfo *flow,JumpTable::RecoveryMode &mode)

{
  JumpTable *jt;

  mode = JumpTable::success;
  jt = linkJumpTable(op);		// Search for pre-existing jumptable
  if (jt != (JumpTable *)0) {
    if (!jt->isOverride()) {
      if (!jt->isPartial() && jt->numEntries() != 0)
	return jt;		// Previously calculated jumptable (NOT an override and NOT incomplete)
    }
    mode = stageJumpTable(partial,jt,op,flow); // Recover empty jumptable or based on override information
    if (mode != JumpTable::success)
      return (JumpTable *)0;
    jt->setIndirectOp(op);	// Relink table back to original op
    return jt;
  }

  if ((flags & jumptablerecovery_dont)!=0)
    return (JumpTable *)0;	// Explicitly told not to recover jumptables
  mode = earlyJumpTableFail(op);
  if (mode != JumpTable::success)
    return (JumpTable *)0;
  JumpTable trialjt;
  mode = stageJumpTable(partial,&trialjt,op,flow);
  if (mode != JumpTable::success)
    return (JumpTable *)0;
  //  if (trialjt.is_twostage())
  //    warning("Jumptable maybe incomplete. Second-stage recovery not implemented",trialjt.Opaddress());
  jt = new JumpTable(&trialjt); // Make the jumptable permanent
  jumpvec.push_back(jt);
  jt->setIndirectOp(op);		// Relink table back to original op
  return jt;
}

/// For each jump-table, for each address, the corresponding basic block index is computed.
/// This also calculates the \e default branch for each jump-table.
/// \param flow is the flow object (mapping addresses to p-code ops)
void Funcdata::switchOverJumpTables(const FlowInfo &flow)

{
  vector<JumpTable *>::iterator iter;

  for(iter=jumpvec.begin();iter!=jumpvec.end();++iter)
    (*iter)->switchOver(flow);
}

void Funcdata::installSwitchDefaults(void)

{
  vector<JumpTable *>::iterator iter;
  for(iter=jumpvec.begin();iter!=jumpvec.end();++iter) {
    JumpTable *jt = *iter;
    PcodeOp *indop = jt->getIndirectOp();
    BlockBasic *ind = indop->getParent();
			 // Mark any switch blocks default edge
    if (jt->getDefaultBlock() != -1) // If a default case is present
      ind->setDefaultSwitch(jt->getDefaultBlock());
  }
}

/// For the current control-flow graph, (re)calculate the loop structure and dominance.
/// This can be called multiple times as changes are made to control-flow.
/// The structured hierarchy is also reset.
void Funcdata::structureReset(void)

{
  vector<JumpTable *>::iterator iter;
  vector<FlowBlock *> rootlist;

  flags &= ~blocks_unreachable;	// Clear any old blocks flag
  bblocks.structureLoops(rootlist);
  bblocks.calcForwardDominator(rootlist);
  if (rootlist.size() > 1)
    flags |= blocks_unreachable;
  // Check for dead jumptables
  vector<JumpTable *> alivejumps;
  for(iter=jumpvec.begin();iter!=jumpvec.end();++iter) {
    JumpTable *jt = *iter;
    PcodeOp *indop = jt->getIndirectOp();
    if (indop->isDead()) {
      warningHeader("Recovered jumptable eliminated as dead code");
      delete jt;
      continue;
    }
    alivejumps.push_back(jt);
  }
  jumpvec = alivejumps;
  sblocks.clear();		// Force structuring algorithm to start over
  //  sblocks.build_copy(bblocks);	// Make copy of the basic block control flow graph
  heritage.forceRestructure();
}

/// \brief Force a specific control-flow edge to be marked as \e unstructured
///
/// The edge is specified by a source and destination Address (of the branch).
/// The resulting control-flow structure will have a \e goto statement modeling
/// the edge.
/// \param pcop is the source Address
/// \param pcdest is the destination Address
/// \return \b true if a control-flow edge was successfully labeled
bool Funcdata::forceGoto(const Address &pcop,const Address &pcdest)

{
  FlowBlock *bl,*bl2;
  PcodeOp *op,*op2;
  int4 i,j;

  for(i=0;i<bblocks.getSize();++i) {
    bl = bblocks.getBlock(i);
    op = bl->lastOp();
    if (op == (PcodeOp *)0) continue;
    if (op->getAddr() != pcop) continue;	// Find op to mark unstructured
    for(j=0;j<bl->sizeOut();++j) {
      bl2 = bl->getOut(j);
      op2 = bl2->lastOp();
      if (op2 == (PcodeOp *)0) continue;
      if (op2->getAddr() != pcdest) continue; // Find particular branch
      bl->setGotoBranch(j);
      return true;
    }
  }
  return false;
}

/// \brief Create a new basic block for holding a merged CBRANCH
///
/// This is used by ConditionalJoin to do the low-level control-flow manipulation
/// to merge identical conditional branches. Given basic blocks containing the two
/// CBRANCH ops to merge, the new block gets one of the two out edges from each block,
/// and the remaining out edges are changed to point into the new block.
/// \param block1 is the basic block containing the first CBRANCH to merge
/// \param block2 is the basic block containing the second CBRANCH
/// \param exita is the first common exit block for the CBRANCHs
/// \param exitb is the second common exit block
/// \param fora_block1ishigh designates which edge is moved for exita
/// \param forb_block1ishigh designates which edge is moved for exitb
/// \param addr is the Address associated with (1 of the) CBRANCH ops
/// \return the new basic block
BlockBasic *Funcdata::nodeJoinCreateBlock(BlockBasic *block1,BlockBasic *block2,
					  BlockBasic *exita,BlockBasic *exitb,
					  bool fora_block1ishigh,bool forb_block1ishigh,const Address &addr)

{
  BlockBasic *newblock = bblocks.newBlockBasic(this);
  newblock->setFlag(FlowBlock::f_joined_block);
  newblock->setInitialRange(addr, addr);
  FlowBlock *swapa,*swapb;

  // Delete 2 of the original edges into exita and exitb
  if (fora_block1ishigh) {		// Remove the edge from block1
    bblocks.removeEdge(block1,exita);
    swapa = block2;
  }
  else {
    bblocks.removeEdge(block2,exita);
    swapa = block1;
  }
  if (forb_block1ishigh) {
    bblocks.removeEdge(block1,exitb);
    swapb = block2;
  }
  else {
    bblocks.removeEdge(block2,exitb);
    swapb = block1;
  }

  // Move the remaining two from block1,block2 to newblock
  bblocks.moveOutEdge(swapa,swapa->getOutIndex(exita),newblock);
  bblocks.moveOutEdge(swapb,swapb->getOutIndex(exitb),newblock);

  bblocks.addEdge(block1,newblock);
  bblocks.addEdge(block2,newblock);
  structureReset();
  return newblock;
}

/// \brief Split given basic block b along an \e in edge
///
/// A copy of the block is made, inheriting the same \e out edges but only the
/// one indicated \e in edge, which is removed from the original block.
/// Other data-flow is \b not affected.
///
/// The ordering of \b inedges determines the ordering for \b b.
///
/// \param b is the given basic block
/// \param inedges is the indexes of the indicated \e in edges
/// \param outedge is the index of the indicated \e out edge
BlockBasic *Funcdata::nodeSplitBlockEdge(BlockBasic *b,const vector<int4> &inedges,int4 outedge)

{
  BlockBasic *bprime = bblocks.newBlockBasic(this);
  bprime->setFlag(FlowBlock::f_duplicate_block);
  bprime->copyRange(b);

  for(vector<int4>::const_iterator iter=inedges.begin();iter!=inedges.end();++iter)
    bblocks.switchEdge(b->getIn(*iter),b,bprime);

  if (outedge == -1) {
    for(int4 i=0;i<b->sizeOut();++i)
      bblocks.addEdge(bprime,b->getOut(i));
  } else {
    bblocks.moveOutEdge(b, outedge, bprime);
  }

  return bprime;
}

BlockBasic *Funcdata::nodeSplit(BlockBasic *b,int4 inedge,int4 outedge)

{
  const vector<int4> ins({inedge});
  return nodeSplit(b,ins,outedge);
}

/// \brief Split control-flow into a basic block, duplicating its p-code into a new block
///
/// P-code is duplicated into another block, and control-flow is modified so that the new
/// block takes over flow from one input and output edge from the original block.
/// \param b is the basic block to be duplicated and split
/// \param inedges are the indexes of the input edges to move to the duplicate block
/// \param outedge is the index of the output edge to move to the duplicate block
/// \return the new basic block
BlockBasic *Funcdata::nodeSplit(BlockBasic *b,const vector<int4> &inedges,int4 outedge)

{
  // Require at least two in edges with no duplicates
  if (b->sizeIn()<=1)
    throw LowlevelError("Cannot nodesplit block with less than two in edges");
  for(int4 i=0;i<b->sizeIn();++i) {
    if (b->getIn(i)->isMark())
      throw LowlevelError("Cannot nodesplit block with redundant in edges");
    b->getIn(i)->setMark();
  }
  for(int4 i=0;i<b->sizeIn();++i)
    b->getIn(i)->clearMark();

  // Require no duplicate out edges
  for(int4 i=0;i<b->sizeOut();++i) {
    if (b->getOut(i)->isMark())
      throw LowlevelError("Cannot nodesplit block with redundant out edges");
    b->getOut(i)->setMark();
  }
  for(int4 i=0;i<b->sizeOut();++i)
    b->getOut(i)->clearMark();

  // Create duplicate block
  BlockBasic *bprime = nodeSplitBlockEdge(b,inedges,outedge);
  structureReset();

  return bprime;
}

/// \brief Switch an outgoing edge from the given \e source block to flow into another block
///
/// This does \e not adjust MULTIEQUAL data-flow.
/// \param inblock is the given \e source block
/// \param outbefore is the other side of the desired edge
/// \param outafter is the new destination block desired
void Funcdata::switchEdge(FlowBlock *inblock,BlockBasic *outbefore,FlowBlock *outafter)

{
  bblocks.switchEdge(inblock,outbefore,outafter);
  structureReset();
}

/// The given block must have a single output block, which will be removed.  The given block
/// has the p-code from the output block concatenated to its own, and it inherits the output
/// block's out edges.
/// \param bl is the given basic block
void Funcdata::spliceBlockBasic(BlockBasic *bl)

{
  BlockBasic *outbl = (BlockBasic *)0;
  if (bl->sizeOut() == 1) {
    outbl = (BlockBasic *)bl->getOut(0);
    if (outbl->sizeIn() != 1)
      outbl = (BlockBasic *)0;
  }
  if (outbl == (BlockBasic *)0)
    throw LowlevelError("Cannot splice basic blocks");
  // Remove any jump op at the end of -bl-
  if (!bl->op.empty()) {
    PcodeOp *jumpop = bl->op.back();
    if (jumpop->isBranch())
      opDestroy(jumpop);
  }
  if (!outbl->op.empty()) {
    // Check for MULTIEQUALs
    PcodeOp *firstop = outbl->op.front();
    if (firstop->code() == CPUI_MULTIEQUAL)
      throw LowlevelError("Splicing block with MULTIEQUAL");
    firstop->clearFlag(PcodeOp::startbasic);
    list<PcodeOp *>::iterator iter;
    // Move ops into -bl-
    for(iter=outbl->beginOp();iter!=outbl->endOp();++iter) {
      PcodeOp *op = *iter;
      op->setParent(bl);        // Reset ops parent to -bl-
    }
    // Move all ops from -outbl- to end of -bl-
    bl->op.splice(bl->op.end(),outbl->op,outbl->op.begin(),outbl->op.end());
    // insertiter should remain valid through splice
    bl->setOrder();                // Reset the seqnum ordering on all the ops
  }
  bl->mergeRange(outbl);        // Update the address cover
  bblocks.spliceBlock(bl);
  structureReset();
}

/// Make a basic clone of the p-code op copying its basic control-flow properties.
/// In the case of a \e branch, the p-code op is not cloned and null is returned.
/// \param op is the given PcodeOp
/// \return the cloned op or null
PcodeOp *CloneOp::clone(PcodeOp *op)

{
  if (op == (PcodeOp *)0) return (PcodeOp *)0;

  PcodeOp *cloneOp = buildOp(*op);
  if (cloneOp == (PcodeOp *)0) return (PcodeOp *)0;

  data.opSetAllInput(cloneOp, buildInputs(op));
  buildOutput(*op, cloneOp);

  return cloneOp;
}

PcodeOp *CloneOp::buildOp(const PcodeOp &origOp)

{
  if (origOp.isBranch()) {
    if (origOp.code() != CPUI_BRANCH)
      throw LowlevelError("Cannot duplicate 2-way or n-way branch in nodesplit");
    return (PcodeOp *)0;
  }
  if (origOp.code() == CPUI_INDIRECT)
    throw LowlevelError("Can't clone INDIRECTs");
  if (origOp.isCall())
    throw LowlevelError("Can't clone CALLs");


  PcodeOp *op = data.newOp(origOp.numInput(),origOp.getAddr());
  data.opSetOpcode(op,origOp.code());
  uint4 fl = origOp.flags & (PcodeOp::startbasic | PcodeOp::nocollapse | PcodeOp::startmark |
      PcodeOp::nonprinting | PcodeOp::halt | PcodeOp::badinstruction | PcodeOp::unimplemented |
      PcodeOp::noreturn | PcodeOp::missing | PcodeOp::indirect_creation | PcodeOp::indirect_store |
      PcodeOp::no_indirect_collapse | PcodeOp::calculated_bool | PcodeOp::ptrflow);
  op->setFlag(fl);
  fl = origOp.addlflags & (PcodeOp::special_prop | PcodeOp::special_print | PcodeOp::incidental_copy |
      PcodeOp::is_cpool_transformed | PcodeOp::stop_type_propagation | PcodeOp::store_unmapped);
  op->setAdditionalFlag(fl);
  return op;
}

/// Map Varnodes that are inputs for PcodeOps in the original basic block to the input slots of
/// the cloned ops. Constants and code ref Varnodes need to be duplicated, other Varnodes are shared
/// between the ops. This routine also pulls an input Varnode out of original MULTIEQUAL ops and adds
/// it back to the cloned MULTIEQUAL ops.
const vector<Varnode *> CloneOp::buildInputs(PcodeOp *origOp)

{
  vector<Varnode *> inputs(origOp->numInput());

  for(int4 i=0;i<origOp->numInput();++i) {
    Varnode *origVn = origOp->getIn(i);
    Varnode *cloneVn;
    if (origVn->isConstant() || origVn->isInput())
      cloneVn = origVn;
    else if (origVn->isAnnotation())
      cloneVn = data.newCodeRef(origVn->getAddr());
    else if (origVn->isFree())
      throw LowlevelError("Can't clone free varnode");
    else {
      cloneVn = origVn;
    }
    inputs[i] = cloneVn;
  }

  return inputs;
}

/// Make a basic clone of a Varnode and its flags. The clone is created
/// as an output Varnode of a previously cloned PcodeOp.
void CloneOp::buildOutput(const PcodeOp &origOp,PcodeOp *cloneOp)

{
  const Varnode *opvn = origOp.getOut();
  if (opvn == (Varnode *)0) return;

  Varnode *newvn = data.newVarnodeOut(opvn->getSize(),opvn->getAddr(),cloneOp);
  uint4 vflags = opvn->getFlags();
  vflags &= (Varnode::externref | Varnode::volatil | Varnode::incidental_copy | Varnode::readonly |
      Varnode::persist | Varnode::addrtied | Varnode::addrforce | Varnode::nolocalalias | Varnode::spacebase |
      Varnode::indirect_creation | Varnode::return_address | Varnode::precislo | Varnode::precishi |
      Varnode::incidental_copy);
  newvn->setFlags(vflags);
  uint2 aflags = opvn->addlflags;
  aflags &= (Varnode::writemask | Varnode::ptrflow | Varnode::stack_store);
  newvn->addlflags |= aflags;
}

const vector<pair<PcodeOp *,PcodeOp *>> CloneOp::cloneBlock(const BlockBasic &origbb,BlockBasic *const clonebb)

{
  vector<pair<PcodeOp *,PcodeOp *>> pair {};
  Funcdata &fd = *clonebb->getFuncdata();

  CloneOp cloner(fd);
  for(list<PcodeOp *>::const_iterator iter=origbb.beginOp();iter!=origbb.endOp();++iter) {
    PcodeOp *origOp = *iter;
    PcodeOp *cloneOp = cloner.clone(origOp);
    if (cloneOp == (PcodeOp *)0) continue;

    fd.opInsertEnd(cloneOp,clonebb);
    pair.emplace_back(origOp,cloneOp);
  }

  return pair;
}

bool CloneOp::canClone(const PcodeOp &op)

{
  if (op.isFlowBreak() || op.isCall()) return false;
  if (op.code() == CPUI_INDIRECT) return false;

  for(int4 i=0;i<op.numInput();++i) {
    const Varnode *ivn = op.getIn(i);
    if (ivn->isFree() && !ivn->isInput() && !ivn->isConstant())
      return false;
  }

  return true;
}

const vector<int4> InputOpCorrector::opposite(const vector<int4> &set,int4 max)

{
  vector<int4> opp;
  for (int4 i=0;i<max;i++) {
    if (std::find(set.begin(),set.end(),i)==set.end()) {
      opp.emplace_back(i);
    }
  }
  return opp;
}

void InputOpCorrector::adjustMultiequal(PcodeOp *const meOp,const vector<int4> &edges)

{
  vector<Varnode *> inputs;
  for(vector<int4>::const_iterator iter=edges.begin();iter!=edges.end();++iter)
    inputs.emplace_back(meOp->getIn(*iter));
  data.opSetAllInput(meOp,inputs);

  if (meOp->numInput() == 1) {
    BlockBasic *bb = meOp->getParent();
    data.opUninsert(meOp);
    data.opSetOpcode(meOp,CPUI_COPY);
    data.opInsertBegin(meOp,bb);
  }
}

void InputOpCorrector::correct(PcodeOp *origOp, PcodeOp *cloneOp)

{
  if (origOp->code() == CPUI_MULTIEQUAL) {
    adjustMultiequal(cloneOp,cloneEdges);
    adjustMultiequal(origOp,origEdges);
  }
}

const set<const BlockBasic *> BlockOpPullback::inbetweenBlock(BlockBasic &src, BlockBasic &dst)

{
  set<const BlockBasic *> out;
  set<const BlockBasic *> queue { &src };

  set<const BlockBasic *>::iterator iter = queue.begin();
  while (iter != queue.end()) {
    const BlockBasic *b = *iter;
    for(int4 i=0;i<b->sizeIn();i++) {
      const BlockBasic *add = (BlockBasic *)b->getIn(i);
      if (add == &dst) {
        continue;
      }
      if (out.find(add) != out.end()) {
        queue.emplace(add);
      }
    }
    out.emplace(b);
    queue.erase(b);
    iter = queue.begin();
  }

  return out;
}

BlockOpPullback::BlockOpPullback(Funcdata &fd, BlockBasic &src, BlockBasic &dst) : data(fd),src(src),dst(dst),inbetween(inbetweenBlock(src, dst))

{
  if (!dst.dominates(&src))
    throw new LowlevelError("Destination does not dominate source");
}

bool BlockOpPullback::moveable(PcodeOp *srcOp) const

{
  if (srcOp == (PcodeOp *)0)
    return false;

  for(int4 i=0;i<srcOp->numInput();i++){
    Varnode *const vn = srcOp->getIn(i);
    if (!vn->isWritten())
      continue;
    PcodeOp *const op = vn->getDef();
    if (pulled.find(op) != pulled.end())
      continue;
    const BlockBasic *const bb = op->getParent();
    if (!bb->dominates(&dst))
      return false;
  }

  OpPullback pullback = OpPullback::check(data,*srcOp);
  {
    PcodeOp *op = srcOp->previousOp();
    const set<PcodeOp *>::const_iterator end = pulled.end();
    while (op!=(PcodeOp *)0) {
      // The \b op might also be scheduled to be pulled
      if (pulled.find(op) == end) {
        if (!pullback.moveOver(*op))
          return false;
      }
      op = op->previousOp();
    }
  }

  set<const BlockBasic *>::const_iterator siter = inbetween.begin();
  const set<const BlockBasic *>::const_iterator send = inbetween.end();
  while (siter!=send) {
    const BlockBasic *bb = *siter++;
    list<PcodeOp *>::const_iterator biter = bb->beginOp();
    const list<PcodeOp *>::const_iterator bend = bb->endOp();
    while (biter!=bend) {
      if (*biter == (PcodeOp *)0)
        continue;
      if (!pullback.moveOver(**biter++))
        return false;
    }
  }

  pulled.emplace(srcOp);
  return true;
}

void BlockOpPullback::execute(void) const

{
  const set<PcodeOp *>::const_iterator end = pulled.end();
  for(set<PcodeOp *>::const_iterator iter=pulled.begin();iter!=end;iter++) {
    PcodeOp *op = *iter;
    {
      ostringstream s;
      s << "Pullback: ";
      op->printDebug(s);
      data.warning(s.str(), op->getAddr());
      data.warningHeader(s.str());
    }
    data.opUninsert(op);
    data.opInsertEnd(op,&dst);
  }
  pulled.clear();
}

BlockOpPullback::OpPullback BlockOpPullback::OpPullback::check(Funcdata &data, const PcodeOp &srcOp)

{
  bool moveLoadStore = false;
  if (srcOp.getEvalType() == PcodeOp::special) {
    // TODO: Move LOAD/STORE?
    return BlockOpPullback::OpPullback(data); // Don't move special ops
  }

  vector<const Varnode *> tiedList;
  bool persist = false;
  for(int4 i=0;i<srcOp.numInput();i++) {
    const Varnode *const in = srcOp.getIn(i);
    if (in->isAddrTied())
      tiedList.push_back(in);
    if (in->isPersist())
      persist = true;
  }

  const Varnode *srcOut = srcOp.getOut();
  // Only allow this op to be moved across a CALL in very restrictive circumstances
  bool crossCalls = false;
  // Check for a normal op where all inputs and output are not address tied
  if (srcOut != (Varnode *)0 && !srcOut->isAddrTied() && !srcOut->isPersist()) {
    if (!persist && tiedList.size() == 0)
      crossCalls = true;
  }

  return BlockOpPullback::OpPullback(data, srcOut,crossCalls,moveLoadStore,tiedList);
}

bool BlockOpPullback::OpPullback::moveOver(const PcodeOp &op) const

{
  if (noCheck)
    return false;

  if (op.getEvalType() == PcodeOp::special) {
    switch (op.code()) {
    case CPUI_LOAD:
      if (!tiedList.empty())
        return false;
      break;
    case CPUI_STORE:
      if (!tiedList.empty())
        return false;
      if (srcOut != (Varnode *)0 && !srcOut->isAddrTied())
        return false;
      break;
    case CPUI_INDIRECT: // Let thru, deal with what's INDIRECTed around separately
    case CPUI_SEGMENTOP:
    case CPUI_CPOOLREF:
    case CPUI_MULTIEQUAL:
    case CPUI_BRANCH:
    case CPUI_BRANCHIND:
    case CPUI_CBRANCH:
      break;
    case CPUI_CALL:
    case CPUI_CALLIND:
    case CPUI_NEW:
      if (!crossCalls)
        return false;
      break;
    case CPUI_RETURN:
      return false;
    default:
      {
        ostringstream str;
        str << "Not sure how to move past ";
        str << get_opname(op.code());
        str << '.';
        data.warning(str.str(), op.getAddr());
      }
      return false;
    }
  }

  const Varnode *const opOut = op.getOut();
  if (opOut != (Varnode*) 0 && opOut->isAddrTied()) {
    // \b op output must not overlap with \b src inputs
    vector<const Varnode*>::const_iterator iter = tiedList.begin();
    const vector<const Varnode*>::const_iterator end = tiedList.end();
    while(iter != end) {
      const Varnode *vn = *iter++;
      if (vn->overlap(*opOut) >= 0 || opOut->overlap(*vn) >= 0)
        return false;
    }
  }

  if (srcOut != (Varnode *)0 && srcOut->isAddrTied()) {
    for(int4 i=0;i<op.numInput();++i) {
      const Varnode *const vn = op.getIn(i);
      if (!vn->isAddrTied())
        continue;
      if (vn->overlap(*srcOut) >= 0 || srcOut->overlap(*vn) >= 0)
        return false;
    }
  }

  return true;
}

BlockBasic *BlockSplitOutputOpCorrector::getDomBeforeCommon(BlockBasic *bb)

{
  while(bb->getImmedDom() != combb) {
    bb = (BlockBasic *)bb->getImmedDom();
    if (bb == (BlockBasic *)0)
      break;
  }

  return bb;
}

Varnode *BlockSplitOutputOpCorrector::createMultiequal(BlockBasic &dombb,Varnode &origVn)

{
  int4 in = dombb.sizeIn();
  if (in == 1) {
    throw LowlevelError("Size should never be one");
  }

  PcodeOp *newOp = data.newOp(in,dombb.getStart());
  Varnode *rvn = data.newUniqueOut(origVn.getSize(),newOp);
  data.opSetOpcode(newOp,CPUI_MULTIEQUAL);
  for(int4 i=0;i<in;++i) {
    // magic: either this or recursive
    data.opSetInput(newOp,&origVn,i);
  }
  data.opInsertBegin(newOp,&dombb);

  return rvn;
}

void BlockSplitOutputOpCorrector::correct(PcodeOp *origOp,PcodeOp *cloneOp)

{
  map<int4, Varnode*> read_map;
  set<PcodeOp *> processed;

  if (origOp == (PcodeOp *)0)
    return;
  if (origOp->getOut() == (Varnode *)0)
    return;
  Varnode &origVn = *origOp->getOut();
  Varnode &cloneVn = *cloneOp->getOut();

  list<PcodeOp *>::const_iterator iter = origVn.beginDescend();
  while(iter != origVn.endDescend()) {
    PcodeOp *op = *iter;

    // All input varnodes for a processed op have been checked
    if (processed.find(op) != processed.end()) {
      iter++;
      continue;
    }
    processed.insert(op);

    BlockBasic *opbb = op->getParent();
    // Same block
    if (&origbb == opbb) continue;

    for(int4 i=0;i<op->numInput();i++) {
      if (op->getIn(i) != &origVn) continue;

      BlockBasic *curbb = opbb;
      if (op->code() == CPUI_MULTIEQUAL)
        curbb = (BlockBasic *)curbb->getIn(i);
      int4 curbb_i = curbb->getIndex();

      // Check if the op block has a suitable varnode
      Varnode *rvn = read_map[curbb_i];
      if (rvn == (Varnode *)0) {
        if (clonebb.dominates(curbb)) {
          rvn = &cloneVn;
        } else if (origbb.dominates(curbb)) {
          rvn = &origVn;
        } else {
          BlockBasic *dombb = getDomBeforeCommon(curbb);
          if (dombb == (BlockBasic *)0) {
            throw LowlevelError("Not dominated by common block");
          }
          int4 dombb_i = dombb->getIndex();

          rvn = read_map[dombb_i];
          if (rvn == (Varnode *)0) {
            rvn = createMultiequal(*dombb,origVn);
            read_map[dombb_i] = rvn;
          }
        }

        read_map[curbb_i] = rvn;
      }

      data.opSetInput(op,rvn,i);
    }

    iter = origVn.beginDescend();
  }
}

} // End namespace ghidra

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
package ghidra.program.model.pcode;

import static ghidra.program.model.pcode.AttributeId.*;
import static ghidra.program.model.pcode.ElementId.*;

import java.util.*;

import ghidra.program.model.address.*;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.VariableStorage;
import ghidra.util.exception.InvalidInputException;

/**
 * 
 *
 * Varnodes and PcodeOps in a coherent graph structure
 */
public class PcodeSyntaxTree implements PcodeFactory {

	private AddressFactory addrFactory;
	private PcodeDataTypeManager datatypeManager;
	private HashMap<Integer, Varnode> refmap;				// Obtain varnode by id
	private final Map<PcodeOp, List<List<Varnode>>> callStorage = new IdentityHashMap<>();
	private HashMap<Integer, PcodeOp> oprefmap;				// Obtain op by SequenceNumber unique id
	private HashMap<Integer, VariableStorage> joinToStorage;	// map "join" offsets to storage
	private HashMap<VariableStorage, Integer> storageToJoin;	// map storage to "join" offsets
	private int joinAllocate;								// next offset to be allocated in join map
	private PcodeOpBank opbank;
	private VarnodeBank vbank;
	private ArrayList<PcodeBlockBasic> bblocks;					// Basic blocks for this syntax tree
	private int uniqId;								// Next uniqId for a created varnode

	public PcodeSyntaxTree(AddressFactory afact, PcodeDataTypeManager dtmanage) {
		addrFactory = afact;
		datatypeManager = dtmanage;
		refmap = null;
		oprefmap = null;
		joinToStorage = null;
		storageToJoin = null;
		joinAllocate = 0;
		opbank = new PcodeOpBank();
		vbank = new VarnodeBank();
		bblocks = new ArrayList<>();
		uniqId = 0;
	}

	public void clear() {
		callStorage.clear();
		refmap = null;
		oprefmap = null;
		joinToStorage = null;
		storageToJoin = null;
		joinAllocate = 0;
		vbank.clear();
		opbank.clear();
		bblocks = new ArrayList<>();
		uniqId = 0;
	}

	@Override
	public Address getJoinAddress(VariableStorage storage) {
		if (storageToJoin == null) {
			return null;
		}
		Integer off = storageToJoin.get(storage);
		if (off == null) {
			return null;
		}
		AddressSpace spc = AddressSpace.VARIABLE_SPACE;
		return spc.getAddress(off.longValue());
	}

	@Override
	public VariableStorage getJoinStorage(Varnode[] pieces) throws InvalidInputException {
		VariableStorage storage;
		try {
			storage = new VariableStorage(datatypeManager.getProgram(), pieces);
		}
		catch (InvalidInputException e) {
			storage = null;
		}
		if (storage == null) {
			// TODO: VariableStorage probably needs to support more piece combinations
			// The decompiler can generate joins that can't be stored.
			// We fill in an emergency storage location in the unique space in these cases
			// because generally we only need a placeholder in the syntax tree.
			// Using a unique allows renaming to work using DynamicHash
			// These awkward joins in many cases are a symptom of other problems, like
			// bad prototypes causing the decompiler to produce weird stuff
			// TODO: We should emit some kind of warning
			int sz = 0;
			for (Varnode piece : pieces) {
				sz += piece.getSize();
			}
			Address uniqaddr = addrFactory.getUniqueSpace().getAddress(0x20000000);
			storage = new VariableStorage(datatypeManager.getProgram(), uniqaddr, sz);
		}
		if (joinToStorage == null) {
			joinToStorage = new HashMap<>();
		}
		if (storageToJoin == null) {
			storageToJoin = new HashMap<>();
		}
		Integer offObject = storageToJoin.get(storage);
		if (offObject != null) {					// Same storage was previously registered
			return joinToStorage.get(offObject);	// Use the old version
		}

		int roundsize = (storage.size() + 15) & 0xfffffff0;
		offObject = Integer.valueOf(joinAllocate);
		joinAllocate += roundsize;
		joinToStorage.put(offObject, storage);
		storageToJoin.put(storage, offObject);
		return storage;
	}

	private VariableStorage findJoinStorage(long offset) {
		if (joinToStorage == null) {
			return null;
		}
		return joinToStorage.get(Integer.valueOf((int) offset));
	}

	@Override
	public VariableStorage buildStorage(Varnode vn) throws InvalidInputException {
		Address addr = vn.getAddress();
		if (addr.getAddressSpace().getType() == AddressSpace.TYPE_VARIABLE) {
			VariableStorage store = findJoinStorage(addr.getOffset());
			if (store == null) {
				throw new InvalidInputException(
					"Missing description of pieces for a varnode in the join address space");
			}
			return store;
		}
		return new VariableStorage(datatypeManager.getProgram(), vn);
	}

	/**
	 * @return an iterator for all Varnodes in the tree ordered by Address
	 */
	public Iterator<VarnodeAST> locRange() {
		return vbank.locRange();
	}

	/**
	 * return Iterator to all Varnodes in the indicated AddressSpace
	 * @param spc -- AddressSpace to restrict Iterator to
	 * @return -- Iterator to Varnodes
	 */
	public Iterator<VarnodeAST> getVarnodes(AddressSpace spc) {
		return vbank.locRange(spc);
	}

	/**
	 * return all Varnodes that start at a given Address
	 * @param addr -- Address of Varnodes
	 * @return -- Iterator to Varnodes
	 */
	public Iterator<VarnodeAST> getVarnodes(Address addr) {
		return vbank.locRange(addr);
	}

	/**
	 * return all Varnodes bounded between two Addresses
	 * @param min -- Minimum Address of Varnodes
	 * @param max -- Maximum Address of Varnodes
	 * @return -- Iterator to Varnodes
	 */
	public Iterator<VarnodeAST> getVarnodes(Address min, Address max) {
		return vbank.locRange(min, max);
	}

	/**
	 * return all Varnodes of a given size that start at a given Address
	 * @param sz -- Size of Varnodes
	 * @param addr -- Starting Address of Varnodes
	 * @return -- Iterator to Varnodes
	 */
	public Iterator<VarnodeAST> getVarnodes(int sz, Address addr) {
		return vbank.locRange(sz, addr);
	}

	/**
	 * return first instance of a Varnode with given size, starting Address,
	 * and bound to an instruction at the given Address
	 * @param sz  -- size of Varnode
	 * @param addr -- starting Address of Varnode
	 * @param pc -- Address of instruction writing to Varnode
	 * @return -- the Varnode
	 */
	public Varnode findVarnode(int sz, Address addr, Address pc) {
		return vbank.find(sz, addr, pc, -1);
	}

	/**
	 * return Varnode of given size and starting Address defined by a PcodeOp
	 * with a given SequenceNumber
	 * @param sz -- size of Varnode
	 * @param addr -- starting Address of Varnode
	 * @param sq -- SequenceNumber of PcodeOp defining the Varnode
	 * @return -- the Varnode
	 */
	public Varnode findVarnode(int sz, Address addr, SequenceNumber sq) {
		return vbank.find(sz, addr, sq.getTarget(), sq.getTime());
	}

	/**
	 * return Varnode of given size and starting Address, which is also an input
	 * @param sz -- size of Varnode
	 * @param addr -- starting Address of Varnode
	 * @return -- the Varnode
	 */
	public Varnode findInputVarnode(int sz, Address addr) {
		return vbank.findInput(sz, addr);
	}

	public int getNumVarnodes() {
		return vbank.size();
	}

	/**
	 * Returns all operations (alive or dead) in {@link SequenceNumber} order. To traverse the
	 * operations within a basic block in block order, use {@link PcodeBlockBasic#getIterator()}.
	 * @return iterator over the operations
	 */
	public Iterator<PcodeOpAST> getPcodeOps() {
		return opbank.allOrdered();
	}

	/**
	 * Returns the operations whose sequence number has the given target address, ordered by
	 * {@link SequenceNumber#getTime()}. To visit matching operations in block order, filter
	 * the block's {@link PcodeBlockBasic#getIterator() iterator} by target address.
	 * @param addr target address
	 * @return iterator over the matching operations
	 */
	public Iterator<PcodeOpAST> getPcodeOps(Address addr) {
		return opbank.allOrdered(addr);
	}

	public PcodeOp getPcodeOp(SequenceNumber sq) {
		return opbank.findOp(sq);
	}

	public ArrayList<PcodeBlockBasic> getBasicBlocks() {
		return bblocks;
	}

	@Override
	public AddressFactory getAddressFactory() {
		return addrFactory;
	}

	@Override
	public PcodeDataTypeManager getDataTypeManager() {
		return datatypeManager;
	}

	@Override
	public Varnode newVarnode(int sz, Address addr) {
		Varnode vn = vbank.create(sz, addr, uniqId);
		uniqId += 1;
		return vn;
	}

	@Override
	public Varnode newVarnode(int sz, Address addr, int id) {
		Varnode vn = vbank.create(sz, addr, id);
		if (uniqId <= id) {
			uniqId = id + 1;
		}
		if (refmap != null) {
			refmap.put(id, vn);
		}
		return vn;
	}

	@Override
	public Varnode setInput(Varnode vn, boolean val) {
		if ((!vn.isInput()) && val) {
			return vbank.setInput(vn);
		}
		if (vn.isInput() && (!val)) {
			vbank.makeFree(vn);
		}
		return vn;
	}

	private void buildVarnodeRefs() {
		refmap = new HashMap<>((int) (1.5 * vbank.size()));
		Iterator<?> iter = vbank.locRange();			// Iterate over all varnodes
		while (iter.hasNext()) {
			VarnodeAST vn = (VarnodeAST) iter.next();
			refmap.put(vn.getUniqueId(), vn);
		}
	}

	@Override
	public Varnode getRef(int id) {
		if (refmap == null) {
			return null;
		}
		return refmap.get(id);
	}

	@Override
	public HighSymbol getSymbol(long symbolId) {
		return null;
	}

	@Override
	public void setDataType(Varnode vn, DataType type) {
		// Not supporting DataType in varnode currently		
	}

	@Override
	public void setAddrTied(Varnode vn, boolean val) {
		VarnodeAST vnast = (VarnodeAST) vn;
		vnast.setAddrtied(val);
	}

	@Override
	public void setPersistent(Varnode vn, boolean val) {
		VarnodeAST vnast = (VarnodeAST) vn;
		vnast.setPersistent(val);
	}

	@Override
	public void setUnaffected(Varnode vn, boolean val) {
		VarnodeAST vnast = (VarnodeAST) vn;
		vnast.setUnaffected(val);
	}

	@Override
	public void setVolatile(Varnode vn, boolean val) {
		// Currently we don't set anything directly on the Varnode
	}

	@Override
	public void setMergeGroup(Varnode vn, short val) {
		VarnodeAST vnast = (VarnodeAST) vn;
		vnast.setMergeGroup(val);
	}

	private void buildOpRefs() {
		oprefmap = new HashMap<>((int) (1.5 * opbank.size()));
		Iterator<?> iter = opbank.allOrdered();
		while (iter.hasNext()) {
			PcodeOp op = (PcodeOp) iter.next();
			oprefmap.put(op.getSeqnum().getTime(), op);
		}
	}

	@Override
	public PcodeOp getOpRef(int id) {
		if (oprefmap == null) {
			buildOpRefs();
		}
		return oprefmap.get(id);
	}

	public void insertBefore(PcodeOp newop, PcodeOp follow) {
		PcodeOpAST newopast = (PcodeOpAST) newop;
		PcodeOpAST followast = (PcodeOpAST) follow;
		PcodeBlockBasic bblock = followast.getParent();
		bblock.insertBefore(followast.getBasicIter(), newopast);
		opbank.markAlive(newopast);
	}

	public void insertAfter(PcodeOp newop, PcodeOp prev) {
		PcodeOpAST newopast = (PcodeOpAST) newop;
		PcodeOpAST prevast = (PcodeOpAST) prev;
		PcodeBlockBasic bblock = prevast.getParent();
		bblock.insertAfter(prevast.getBasicIter(), newopast);
		opbank.markAlive(newopast);
	}

	void setCallStorage(PcodeOp op, List<List<Varnode>> storage) {
		callStorage.put(op, storage);
	}

	/**
	 * @param op a decoded CALL or CALLIND
	 * @param slot one-based argument index
	 * @return the sole piece from {@link #getCallArgumentStoragePieces}, or null
	 */
	public Varnode getCallArgumentStorage(PcodeOp op, int slot) {
		List<Varnode> pieces = getCallArgumentStoragePieces(op, slot);
		return pieces.size() == 1 ? pieces.get(0) : null;
	}

	/**
	 * Get the original call's physical storage, most significant piece first.
	 * Stack offsets are callee-relative. Zero constants denote padding.
	 * Editing or detaching the op does not change this snapshot.
	 * @param op a decoded CALL or CALLIND
	 * @param slot one-based argument index at decode time
	 * @return the pieces, or an empty list for unknown storage or a deleted op
	 */
	public List<Varnode> getCallArgumentStoragePieces(PcodeOp op, int slot) {
		List<List<Varnode>> storage = callStorage.get(op);
		return storage == null || slot <= 0 || slot > storage.size() ? List.of() : storage.get(slot - 1);
	}

	public void setOpcode(PcodeOp op, int opc) {
		opbank.changeOpcode(op, opc);
	}

	public void setOutput(PcodeOp op, Varnode vn) {
		if (vn == op.getOutput()) {
			return;			// Output already set to this
		}
		if (op.getOutput() != null) {
			unSetOutput(op);
		}

		if (vn.getDef() != null) {
			unSetOutput(vn.getDef());
		}
		vn = vbank.setDef(vn, op);
		op.setOutput(vn);
	}

	public void unSetOutput(PcodeOp op) {
		Varnode vn = op.getOutput();
		if (vn == null) {
			return;		// Nothing to do
		}
		op.setOutput(null);
		vbank.makeFree(vn);
	}

	public void setInput(PcodeOp op, Varnode vn, int slot) {
		if (slot >= op.getNumInputs()) {
			op.setInput(null, slot);					// Expand number of inputs as necessary
		}
		if (op.getInput(slot) != null) {
			unSetInput(op, slot);
		}
		if (vn != null) {
			VarnodeAST vnast = (VarnodeAST) vn;
			vnast.addDescendant(op);
			op.setInput(vnast, slot);
		}
	}

	public void unSetInput(PcodeOp op, int slot) {
		VarnodeAST vn = (VarnodeAST) op.getInput(slot);
		vn.removeDescendant(op);
		op.setInput(null, slot);
	}

	public void unInsert(PcodeOp op) {
		opbank.markDead(op);
		op.getParent().remove(op);
	}

	public void delete(PcodeOp op) {
		if (op.isDead()) {
			callStorage.remove(op);
		}
		opbank.destroy(op);
	}

	public void unlink(PcodeOpAST op) {
		unSetOutput(op);
		for (int i = 0; i < op.getNumInputs(); ++i) {
			unSetInput(op, i);
		}
		if (op.getParent() != null) {
			unInsert(op);
		}
	}

	@Override
	public PcodeOp newOp(SequenceNumber sq, int opc, ArrayList<Varnode> inputs, Varnode output) {
		PcodeOp op = opbank.create(opc, inputs.size(), sq);
		if (output != null) {
			setOutput(op, output);
		}
		for (int i = 0; i < inputs.size(); ++i) {
			setInput(op, inputs.get(i), i);
		}
		if (oprefmap != null) {
			oprefmap.put(sq.getTime(), op);
		}
		return op;
	}

	private void decodeVarnode(Decoder decoder) throws DecoderException {
		int el = decoder.openElement(ELEM_VARNODES);
		for (;;) {
			int subId = decoder.peekElement();
			if (subId == 0) {
				break;
			}
			Varnode.decode(decoder, this);
		}
		decoder.closeElement(el);
	}

	private void decodeBasicBlock(Decoder decoder, BlockMap resolver) throws DecoderException {
		int el = decoder.openElement(ELEM_BLOCK);
		int order = 0;
		PcodeBlockBasic bl = new PcodeBlockBasic();
		bl.decodeHeader(decoder);
		bl.decodeBody(decoder, resolver);
		for (;;) {
			int subel = decoder.peekElement();
			if (subel == 0) {
				break;
			}
			PcodeOp op = PcodeOp.decode(decoder, this);
			op.setOrder(order);
			order += 1;
			bl.insertEnd(op);
		}
		int index = bl.getIndex();
		while (bblocks.size() <= index) {
			bblocks.add(null);
		}
		bblocks.set(index, bl);
		decoder.closeElement(el);
	}

	private void decodeBlockEdge(Decoder decoder) throws DecoderException {
		int el = decoder.openElement(ELEM_BLOCKEDGE);
		int blockInd = (int) decoder.readSignedInteger(ATTRIB_INDEX);
		PcodeBlockBasic curBlock = bblocks.get(blockInd);
		for (;;) {
			int subel = decoder.peekElement();
			if (subel == 0) {
				break;
			}
			curBlock.decodeNextInEdge(decoder, bblocks);
		}
		decoder.closeElement(el);
	}

	public void decode(Decoder decoder) throws DecoderException {
		int el = decoder.openElement(ELEM_AST);
		if (!vbank.isEmpty()) {
			clear();
		}
		decodeVarnode(decoder);
		buildVarnodeRefs();										// Build the HashMap
		BlockMap blockMap = new BlockMap(addrFactory);
		for (;;) {
			int subel = decoder.peekElement();
			if (subel == 0) {
				break;
			}
			else if (subel == ELEM_BLOCK.id()) {
				decodeBasicBlock(decoder, blockMap);		// Read a basic block and all its PcodeOps				
			}
			else {
				decodeBlockEdge(decoder);
			}
		}
		decoder.closeElement(el);
	}
}

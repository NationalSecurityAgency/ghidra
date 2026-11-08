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
#include "architecture.hh"
#include "dynamic.hh"
#include "funcdata.hh"
#include "test.hh"
#include <sstream>

namespace ghidra {

class DynamicHashTestEnvironment {
  Architecture *glb;
  DocumentStorage store;
public:
  DynamicHashTestEnvironment(void) { glb = (Architecture *)0; }
  ~DynamicHashTestEnvironment(void) { if (glb != (Architecture *)0) delete glb; }
  Architecture *getArch(void);
};

static DynamicHashTestEnvironment theDynamicHashEnviron;

Architecture *DynamicHashTestEnvironment::getArch(void)

{
  if (glb != (Architecture *)0) return glb;
  string xml =
    "<binaryimage arch=\"x86:LE:64:default:gcc\">"
    "<bytechunk space=\"ram\" offset=\"0x100000\" readonly=\"true\">"
    "554889e55dc3"
    "</bytechunk>"
    "</binaryimage>";
  istringstream is(xml);
  Element *el = store.parseDocument(is)->getRoot();
  store.registerTag(el);
  ArchitectureCapability *capa = ArchitectureCapability::getCapability("xml");
  glb = capa->buildArchitecture("test", "", &cerr);
  glb->init(store);
  return glb;
}

TEST(dynamichash_uniquehash_op_oplist_preserved)

{
  Architecture *glb = theDynamicHashEnviron.getArch();
  Address defAddr(glb->getDefaultCodeSpace(), 0x100000);
  Address addAddr(glb->getDefaultCodeSpace(), 0x100005);
  Scope *globalScope = glb->symboltab->getGlobalScope();
  FunctionSymbol *fsym = globalScope->addFunction(defAddr, "dynamichash_test");
  Funcdata *fd = fsym->getFunction();
  AddrSpace *regSpace = glb->getSpaceByName("register");
  {
    BlockBasic bbObj(fd);
    BlockBasic *bb = &bbObj;
    Varnode *rawA = fd->newVarnode(8, Address(regSpace, 0x1500));
    rawA = fd->setInputVarnode(rawA);
    Varnode *rawB = fd->newVarnode(8, Address(regSpace, 0x1508));
    rawB = fd->setInputVarnode(rawB);
    Varnode *in1 = fd->newVarnode(8, Address(regSpace, 0x1510));
    in1 = fd->setInputVarnode(in1);

    PcodeOp *addOps[9];
    for (int4 i = 0; i < 9; ++i) {
      PcodeOp *defOp = fd->newOp(2, defAddr);
      fd->opSetOpcode(defOp, (i < 2) ? CPUI_INT_XOR : CPUI_INT_OR);
      Varnode *defOut = fd->newUniqueOut(8, defOp);
      fd->opSetInput(defOp, rawA, 0);
      fd->opSetInput(defOp, rawB, 1);
      fd->opInsertEnd(defOp, bb);

      PcodeOp *addOp = fd->newOp(2, addAddr);
      fd->opSetOpcode(addOp, CPUI_INT_ADD);
      fd->newUniqueOut(8, addOp);
      fd->opSetInput(addOp, defOut, 0);
      fd->opSetInput(addOp, in1, 1);
      fd->opInsertEnd(addOp, bb);
      addOps[i] = addOp;
    }

    DynamicHash dhash0;
    dhash0.uniqueHash(addOps[0], 0, fd);
    ASSERT(dhash0.getHash() == 0x0010526035159a7bULL);
    DynamicHash dhash1;
    dhash1.uniqueHash(addOps[1], 0, fd);
    ASSERT(dhash1.getHash() == 0x0012526035159a7bULL);

    DynamicHash finder;
    ASSERT(finder.findOp(fd, dhash0.getAddress(), dhash0.getHash()) == addOps[0]);
    ASSERT(finder.findOp(fd, dhash1.getAddress(), dhash1.getHash()) == addOps[1]);
  }
  globalScope->removeSymbol(fsym);
}

TEST(dynamichash_uniquehash_varnode_champion_preserved)

{
  Architecture *glb = theDynamicHashEnviron.getArch();
  Address defAddr(glb->getDefaultCodeSpace(), 0x100001);
  Address addAddr(glb->getDefaultCodeSpace(), 0x100006);
  Scope *globalScope = glb->symboltab->getGlobalScope();
  FunctionSymbol *fsym = globalScope->addFunction(defAddr, "dynamichash_vn_test");
  Funcdata *fd = fsym->getFunction();
  AddrSpace *regSpace = glb->getSpaceByName("register");
  {
    BlockBasic bbObj(fd);
    BlockBasic *bb = &bbObj;
    Varnode *rawA = fd->newVarnode(8, Address(regSpace, 0x1510));
    rawA = fd->setInputVarnode(rawA);
    Varnode *rawB = fd->newVarnode(8, Address(regSpace, 0x1518));
    rawB = fd->setInputVarnode(rawB);
    Varnode *in1 = fd->newVarnode(8, Address(regSpace, 0x1520));
    in1 = fd->setInputVarnode(in1);

    Varnode *addOuts[9];
    for (int4 i = 0; i < 9; ++i) {
      PcodeOp *defOp = fd->newOp(2, defAddr);
      fd->opSetOpcode(defOp, (i < 2) ? CPUI_INT_XOR : CPUI_INT_OR);
      Varnode *defOut = fd->newUniqueOut(8, defOp);
      fd->opSetInput(defOp, rawA, 0);
      fd->opSetInput(defOp, rawB, 1);
      fd->opInsertEnd(defOp, bb);

      PcodeOp *addOp = fd->newOp(2, addAddr);
      fd->opSetOpcode(addOp, CPUI_INT_ADD);
      addOuts[i] = fd->newVarnodeOut(8, Address(regSpace, 0x1530), addOp);
      fd->opSetInput(addOp, defOut, 0);
      fd->opSetInput(addOp, in1, 1);
      fd->opInsertEnd(addOp, bb);
    }

    DynamicHash dhash0;
    dhash0.uniqueHash(addOuts[0], fd);
    ASSERT(dhash0.getHash() == 0x0010127fcb952cb2ULL);
    DynamicHash dhash1;
    dhash1.uniqueHash(addOuts[1], fd);
    ASSERT(dhash1.getHash() == 0x0012127fcb952cb2ULL);

    DynamicHash finder;
    ASSERT(finder.findVarnode(fd, dhash0.getAddress(), dhash0.getHash()) == addOuts[0]);
    ASSERT(finder.findVarnode(fd, dhash1.getAddress(), dhash1.getHash()) == addOuts[1]);
  }
  globalScope->removeSymbol(fsym);
}

} // End namespace ghidra

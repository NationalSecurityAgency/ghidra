// DisasmContextDiag.java - diagnostic: dump context at sample addresses
// @category Disassembly / Diagnostic
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.ProgramContext;
import java.math.BigInteger;

public class DisasmContextDiag extends GhidraScript {
    @Override
    public void run() throws Exception {
        Language lang = currentProgram.getLanguage();
        Register base = lang.getContextBaseRegister();
        Register addrsize = lang.getRegister("addrsize");
        Register opsize = lang.getRegister("opsize");
        Register bit64 = lang.getRegister("bit64");
        ProgramContext pc = currentProgram.getProgramContext();
        println("LANG=" + lang.getLanguageID().getIdAsString());
        println("BASE=" + (base != null ? base.getName() + " bits=" + base.getBitLength() : "null"));
        println("REGS addrsize=" + addrsize + " opsize=" + opsize + " bit64=" + bit64);

        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        int n = 0;
        while (it.hasNext() && n < 5) {
            Instruction ins = it.next();
            Address a = ins.getMinAddress();
            println("--- addr=" + a + " mnem=" + ins.getMnemonicString() + " len=" + ins.getLength());
            println("  getValue(base)=" + pc.getValue(base, a, false));
            println("  getDefaultValue(base)=" + (pc.getDefaultValue(base,a)!=null?pc.getDefaultValue(base,a).getUnsignedValue():"null"));
            println("  getDisassemblyContext(base)=" + (pc.getDisassemblyContext(a)!=null?pc.getDisassemblyContext(a).getUnsignedValue():"null"));
            if (addrsize!=null) println("  addrsize val=" + pc.getValue(addrsize,a,false) + " default=" + (pc.getDefaultValue(addrsize,a)!=null?pc.getDefaultValue(addrsize,a).getUnsignedValue():"null") + " lsb=" + addrsize.getLeastSignificantBit() + " lsbInBase=" + addrsize.getLeastSignificantBitInBaseRegister() + " off=" + addrsize.getOffset() + " bits=" + addrsize.getBitLength() + " baseOff=" + (base!=null?base.getOffset():"?"));
            if (opsize!=null) println("  opsize val=" + pc.getValue(opsize,a,false) + " default=" + (pc.getDefaultValue(opsize,a)!=null?pc.getDefaultValue(opsize,a).getUnsignedValue():"null"));
            n++;
        }
    }
}

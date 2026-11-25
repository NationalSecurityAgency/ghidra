import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.ProgramContext;
import java.math.BigInteger;

public class DisasmCtxDiag2 extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address addr = currentProgram.getImageBase();
        ProgramContext pc = currentProgram.getProgramContext();
        Register base = pc.getBaseContextRegister();
        println("base=" + (base==null?"null":base.getName()) + " bits=" + (base==null?0:base.getBitLength()));

        RegisterValue rv1 = pc.getRegisterValue(base, addr);
        println("getRegisterValue(base)=" + (rv1==null?"null":rv1.toString()));
        RegisterValue rv2 = pc.getDefaultValue(base, addr);
        println("getDefaultValue(base)=" + (rv2==null?"null":rv2.toString()));
        RegisterValue rv3 = pc.getDisassemblyContext(addr);
        println("getDisassemblyContext(addr)=" + (rv3==null?"null":rv3.toString()));
        if (rv3 != null) {
            BigInteger v = rv3.getUnsignedValueIgnoreMask();
            println("  unsignedIgnoreMask=" + v + " hex=" + v.toString(16));
        }
        // list all context registers with values/defaults at addr
        for (Register r : pc.getContextRegisters()) {
            BigInteger val = pc.getValue(r, addr, false);
            RegisterValue def = pc.getDefaultValue(r, addr);
            println("reg " + r.getName() + " lsbInBase=" + r.getLeastSignificantBitInBaseRegister()
                    + " bits=" + r.getBitLength()
                    + " val=" + val
                    + " def=" + (def==null?"null":def.getUnsignedValue()));
        }
    }
}

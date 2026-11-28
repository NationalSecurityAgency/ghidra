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
// ExportStateScript.java
//
// Headless GhidraScript (-postScript) that dumps deterministic program state to
// JSON so compare-db.ps1 can prove that a headless import produces the same
// program state with the db.buffers native flag on and off (mvp-plan.md G2-sem).
//
// Script args (via analyzeHeadless -postScript ... <args>):
//   -jsonOut <path>      output JSON file (required; a bare first arg path also works)
//   -maxFunctions <n>    cap the number of functions decompiled into the `decompiled`
//                        section (default 0 = every function). When capped, the section
//                        reports truncated=true and its true total in count.
//
// Output shape (all arrays sorted; counts are TRUE totals even when capped):
//   program      name/languageID/compilerSpecId/imageBase/minAddress/maxAddress
//                + memoryBlocks [{name,start,end,permissions,initialized}]
//   functions    {count,truncated,items:[{entry,name,bodyMin,bodyMax,isThunk,callingConvention}]}
//   symbols      {count,truncated,items:[{address,name,type,namespace,isPrimary}]}   cap 20000
//   instructions {count,truncated,items:[{address,mnemonic,length,flowType}]}        cap 20000
//   references   {count,truncated,items:[{from,to,type}]}                            cap 20000
//   dataTypes    {count,truncated,names:[...]}                                       cap 5000
//   definedData  {count}
//   decompiled   {count,truncated,items:[{entry,name,c} | {entry,name,error}]}
//                C text is the decompiler's raw output for one function; a function
//                that fails to decompile carries an `error` string instead of `c`.
//   truncatedSections [names]
//
// Progress lines: EXPORT <section> <count>, then EXPORT_DONE <path>.
//
// @category ProgramDB / Validation

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

public class ExportStateScript extends GhidraScript {

    private static final int CAP_SYMBOLS = 20000;
    private static final int CAP_INSTRUCTIONS = 20000;
    private static final int CAP_REFERENCES = 20000;
    private static final int CAP_DATATYPES = 5000;

    @Override
    public void run() throws Exception {
        String jsonOut = resolveJsonOut(getScriptArgs());
        if (jsonOut == null) {
            println("ERROR: missing jsonOut");
            return;
        }

        StringBuilder json = new StringBuilder(1 << 20);
        List<String> truncatedSections = new ArrayList<String>();

        json.append("{\n");
        json.append("  \"schema\": \"ghidra-program-state/1\",\n");
        json.append("  \"program\": ");
        appendProgram(json);
        json.append(",\n");

        appendFunctions(json, truncatedSections);
        json.append(",\n");
        appendSymbols(json, truncatedSections);
        json.append(",\n");
        appendInstructions(json, truncatedSections);
        json.append(",\n");
        appendReferences(json, truncatedSections);
        json.append(",\n");
        appendDataTypes(json, truncatedSections);
        json.append(",\n");
        appendDefinedData(json);
        json.append(",\n");
        appendDecompiled(json, truncatedSections);
        json.append(",\n");

        StringBuilder ts = new StringBuilder("[");
        for (int i = 0; i < truncatedSections.size(); i++) {
            if (i > 0) {
                ts.append(", ");
            }
            ts.append(q(truncatedSections.get(i)));
        }
        ts.append("]");
        json.append("  \"truncatedSections\": ").append(ts).append("\n");
        json.append("}\n");

        File out = new File(jsonOut);
        File parent = out.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        Files.write(out.toPath(), json.toString().getBytes(StandardCharsets.UTF_8));
        println("EXPORT_DONE " + out.getAbsolutePath());
    }

    // ---------------------------------------------------------------- args

    private static String resolveJsonOut(String[] args) {
        String jsonOut = null;
        if (args == null) {
            return null;
        }
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a == null) {
                continue;
            }
            if ("-jsonOut".equals(a)) {
                if (i + 1 < args.length) {
                    jsonOut = args[++i];
                }
            }
            else if (a.startsWith("-jsonOut=")) {
                jsonOut = a.substring("-jsonOut=".length());
            }
            else if (!a.startsWith("-") && jsonOut == null) {
                jsonOut = a; // bare first-arg path
            }
        }
        if (jsonOut == null || jsonOut.trim().isEmpty()) {
            return null;
        }
        return jsonOut.trim();
    }

    // ------------------------------------------------------------ args (2)

    private static int resolveMaxFunctions(String[] args) {
        if (args == null) {
            return 0;
        }
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a == null) {
                continue;
            }
            String v = null;
            if ("-maxFunctions".equals(a) && i + 1 < args.length) {
                v = args[++i];
            }
            else if (a.startsWith("-maxFunctions=")) {
                v = a.substring("-maxFunctions=".length());
            }
            if (v != null) {
                try {
                    return Math.max(0, Integer.parseInt(v.trim()));
                }
                catch (NumberFormatException e) {
                    return 0;
                }
            }
        }
        return 0;
    }

    // ------------------------------------------------------------- program

    private void appendProgram(StringBuilder json) {
        json.append("{\n");
        json.append("    \"name\": ").append(q(currentProgram.getName())).append(",\n");
        json.append("    \"languageID\": ")
            .append(q(currentProgram.getLanguageID().toString())).append(",\n");
        json.append("    \"compilerSpecId\": ")
            .append(q(currentProgram.getCompilerSpec().getCompilerSpecID().toString()))
            .append(",\n");
        json.append("    \"imageBase\": ").append(q(addr(currentProgram.getImageBase())))
            .append(",\n");
        json.append("    \"minAddress\": ").append(q(addr(currentProgram.getMinAddress())))
            .append(",\n");
        json.append("    \"maxAddress\": ").append(q(addr(currentProgram.getMaxAddress())))
            .append(",\n");

        List<Rec> blocks = new ArrayList<Rec>();
        Memory mem = currentProgram.getMemory();
        MemoryBlock[] arr = mem.getBlocks();
        for (MemoryBlock b : arr) {
            StringBuilder o = new StringBuilder();
            o.append("{\"name\": ").append(q(b.getName()));
            o.append(", \"start\": ").append(q(addr(b.getStart())));
            o.append(", \"end\": ").append(q(addr(b.getEnd())));
            o.append(", \"permissions\": ").append(q(permissions(b)));
            o.append(", \"initialized\": ").append(b.isInitialized());
            o.append("}");
            blocks.add(new Rec(offset(b.getStart()), o.toString()));
        }
        sortRecs(blocks);
        json.append("    \"memoryBlocks\": ").append(joinRecs(blocks)).append("\n");
        json.append("  }");
    }

    private static String permissions(MemoryBlock b) {
        return (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-");
    }

    // ----------------------------------------------------------- functions

    private void appendFunctions(StringBuilder json, List<String> truncated) {
        List<Rec> recs = new ArrayList<Rec>();
        long total = 0;
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            total++;
            AddressSetView body = f.getBody();
            StringBuilder o = new StringBuilder();
            o.append("{\"entry\": ").append(q(addr(f.getEntryPoint())));
            o.append(", \"name\": ").append(q(f.getName()));
            o.append(", \"bodyMin\": ").append(q(addr(body == null ? null : body.getMinAddress())));
            o.append(", \"bodyMax\": ").append(q(addr(body == null ? null : body.getMaxAddress())));
            o.append(", \"isThunk\": ").append(f.isThunk());
            o.append(", \"callingConvention\": ")
                .append(q(f.getCallingConventionName()));
            o.append("}");
            recs.add(new Rec(offset(f.getEntryPoint()), o.toString()));
        }
        sortRecs(recs);
        // functions are not capped; the flag is written for schema uniformity
        boolean trunc = false;
        println("EXPORT functions " + total);
        json.append("  \"functions\": {");
        json.append("\"count\": ").append(total).append(", ");
        json.append("\"truncated\": ").append(trunc).append(", ");
        json.append("\"items\": ").append(joinRecs(recs)).append("}");
    }

    // ------------------------------------------------------------- symbols

    private void appendSymbols(StringBuilder json, List<String> truncated) {
        List<Rec> recs = new ArrayList<Rec>();
        long total = 0;
        SymbolTable st = currentProgram.getSymbolTable();
        SymbolIterator it = st.getAllSymbols(true);
        while (it.hasNext()) {
            Symbol s = it.next();
            total++;
            if (recs.size() >= CAP_SYMBOLS) {
                continue;
            }
            Namespace ns = s.getParentNamespace();
            StringBuilder o = new StringBuilder();
            o.append("{\"address\": ").append(q(addr(s.getAddress())));
            o.append(", \"name\": ").append(q(s.getName()));
            o.append(", \"type\": ").append(q(s.getSymbolType().toString()));
            o.append(", \"namespace\": ").append(q(ns == null ? "" : ns.getName()));
            o.append(", \"isPrimary\": ").append(s.isPrimary());
            o.append("}");
            recs.add(new Rec(offset(s.getAddress()), o.toString()));
        }
        sortRecs(recs);
        boolean trunc = total > recs.size();
        if (trunc) {
            truncated.add("symbols");
        }
        println("EXPORT symbols " + total);
        json.append("  \"symbols\": {");
        json.append("\"count\": ").append(total).append(", ");
        json.append("\"truncated\": ").append(trunc).append(", ");
        json.append("\"items\": ").append(joinRecs(recs)).append("}");
    }

    // -------------------------------------------------------- instructions

    private void appendInstructions(StringBuilder json, List<String> truncated) {
        List<Rec> recs = new ArrayList<Rec>();
        long total = 0;
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction insn = it.next();
            total++;
            if (recs.size() >= CAP_INSTRUCTIONS) {
                continue;
            }
            StringBuilder o = new StringBuilder();
            o.append("{\"address\": ").append(q(addr(insn.getAddress())));
            o.append(", \"mnemonic\": ").append(q(insn.getMnemonicString()));
            o.append(", \"length\": ").append(insn.getLength());
            o.append(", \"flowType\": ").append(q(String.valueOf(insn.getFlowType())));
            o.append("}");
            recs.add(new Rec(offset(insn.getAddress()), o.toString()));
        }
        sortRecs(recs);
        boolean trunc = total > recs.size();
        if (trunc) {
            truncated.add("instructions");
        }
        println("EXPORT instructions " + total);
        json.append("  \"instructions\": {");
        json.append("\"count\": ").append(total).append(", ");
        json.append("\"truncated\": ").append(trunc).append(", ");
        json.append("\"items\": ").append(joinRecs(recs)).append("}");
    }

    // ---------------------------------------------------------- references

    private void appendReferences(StringBuilder json, List<String> truncated) {
        List<Rec> recs = new ArrayList<Rec>();
        long total = 0;
        ReferenceManager rm = currentProgram.getReferenceManager();
        Address start = currentProgram.getMinAddress();
        if (start != null) {
            ReferenceIterator it = rm.getReferenceIterator(start);
            while (it.hasNext()) {
                Reference r = it.next();
                total++;
                if (recs.size() >= CAP_REFERENCES) {
                    continue;
                }
                Address from = r.getFromAddress();
                Address to = r.getToAddress();
                StringBuilder o = new StringBuilder();
                o.append("{\"from\": ").append(q(addr(from)));
                o.append(", \"to\": ").append(q(addr(to)));
                o.append(", \"type\": ").append(q(String.valueOf(r.getReferenceType())));
                o.append("}");
                recs.add(new Rec(offset(from), o.toString()));
            }
        }
        sortRecs(recs);
        boolean trunc = total > recs.size();
        if (trunc) {
            truncated.add("references");
        }
        println("EXPORT references " + total);
        json.append("  \"references\": {");
        json.append("\"count\": ").append(total).append(", ");
        json.append("\"truncated\": ").append(trunc).append(", ");
        json.append("\"items\": ").append(joinRecs(recs)).append("}");
    }

    // ----------------------------------------------------------- dataTypes

    private void appendDataTypes(StringBuilder json, List<String> truncated) {
        List<String> names = new ArrayList<String>();
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) {
            DataType dt = it.next();
            names.add(dt.getName());
        }
        long total = names.size();
        Collections.sort(names);
        boolean trunc = total > CAP_DATATYPES;
        if (trunc) {
            truncated.add("dataTypes");
            while (names.size() > CAP_DATATYPES) {
                names.remove(names.size() - 1); // keep the sorted low end
            }
        }
        println("EXPORT dataTypes " + total);
        json.append("  \"dataTypes\": {");
        json.append("\"count\": ").append(total).append(", ");
        json.append("\"truncated\": ").append(trunc).append(", ");
        StringBuilder arr = new StringBuilder("[");
        for (int i = 0; i < names.size(); i++) {
            if (i > 0) {
                arr.append(", ");
            }
            arr.append(q(names.get(i)));
        }
        arr.append("]");
        json.append("\"names\": ").append(arr).append("}");
    }

    // ---------------------------------------------------------- definedData

    private void appendDefinedData(StringBuilder json) {
        long total = currentProgram.getListing().getNumDefinedData();
        println("EXPORT definedData " + total);
        json.append("  \"definedData\": {\"count\": ").append(total).append("}");
    }

    // ---------------------------------------------------------- decompiled

    private void appendDecompiled(StringBuilder json, List<String> truncated) {
        int maxFunctions = resolveMaxFunctions(getScriptArgs());

        List<Function> funcs = new ArrayList<Function>();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            funcs.add(it.next());
        }
        Collections.sort(funcs, new Comparator<Function>() {
            @Override
            public int compare(Function a, Function b) {
                int c = Long.compareUnsigned(a.getEntryPoint().getOffset(),
                    b.getEntryPoint().getOffset());
                return c != 0 ? c : a.getName().compareTo(b.getName());
            }
        });
        long total = funcs.size();
        int limit = (maxFunctions > 0 && maxFunctions < funcs.size()) ? maxFunctions : funcs.size();
        boolean trunc = limit < funcs.size();
        if (trunc) {
            truncated.add("decompiled");
        }

        DecompInterface ifc = new DecompInterface();
        String openError = null;
        int timeoutSecs = 60;
        try {
            DecompileOptions options = new DecompileOptions();
            ifc.setOptions(options);
            ifc.toggleCCode(true);
            ifc.toggleSyntaxTree(true);
            ifc.setSimplificationStyle("decompile");
            timeoutSecs = options.getDefaultTimeout();
            if (timeoutSecs <= 0) {
                timeoutSecs = 60;
            }
            if (!ifc.openProgram(currentProgram)) {
                openError = "decompiler openProgram failed: " + ifc.getLastMessage();
            }
        }
        catch (Exception e) {
            openError = "decompiler init failed: " + e;
        }

        List<Rec> recs = new ArrayList<Rec>();
        int withText = 0;
        int withError = 0;
        try {
            for (int i = 0; i < limit; i++) {
                Function f = funcs.get(i);
                StringBuilder o = new StringBuilder();
                o.append("{\"entry\": ").append(q(addr(f.getEntryPoint())));
                o.append(", \"name\": ").append(q(f.getName()));
                String c = null;
                String err = openError;
                if (err == null) {
                    try {
                        DecompileResults res = ifc.decompileFunction(f, timeoutSecs, getMonitor());
                        if (res == null) {
                            err = "decompileFunction returned null";
                        }
                        else if (!res.decompileCompleted()) {
                            String why = res.isTimedOut() ? "timed out" : "incomplete";
                            String msg = res.getErrorMessage();
                            err = "decompile " + why +
                                (msg == null || msg.isEmpty() ? "" : ": " + msg);
                        }
                        else {
                            DecompiledFunction df = res.getDecompiledFunction();
                            if (df == null) {
                                err = "no C output";
                            }
                            else {
                                c = df.getC();
                            }
                        }
                    }
                    catch (Exception e) {
                        err = "exception: " + e;
                    }
                }
                if (err != null) {
                    o.append(", \"error\": ").append(q(err));
                    withError++;
                }
                else {
                    o.append(", \"c\": ").append(q(c == null ? "" : c));
                    withText++;
                }
                o.append("}");
                recs.add(new Rec(offset(f.getEntryPoint()), o.toString()));
            }
        }
        finally {
            try {
                ifc.dispose();
            }
            catch (Exception e) {
                // best effort: the process may already be gone
            }
        }
        sortRecs(recs);
        println("EXPORT decompiled " + total);
        json.append("  \"decompiled\": {");
        json.append("\"count\": ").append(total).append(", ");
        json.append("\"truncated\": ").append(trunc).append(", ");
        json.append("\"items\": ").append(joinRecs(recs)).append("}");
        if (withError > 0) {
            println("EXPORT decompiled_errors " + withError + " ok=" + withText +
                " error=" + withError);
        }
    }

    // ------------------------------------------------------------- helpers

    private static final class Rec {
        final long off;
        final String key;

        Rec(long off, String key) {
            this.off = off;
            this.key = key;
        }
    }

    private static void sortRecs(List<Rec> recs) {
        Collections.sort(recs, new Comparator<Rec>() {
            @Override
            public int compare(Rec a, Rec b) {
                int c = Long.compareUnsigned(a.off, b.off);
                return c != 0 ? c : a.key.compareTo(b.key);
            }
        });
    }

    private static String joinRecs(List<Rec> recs) {
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < recs.size(); i++) {
            if (i > 0) {
                b.append(",\n    ");
            }
            b.append(recs.get(i).key);
        }
        return b.append("]").toString();
    }

    private static long offset(Address a) {
        return a == null ? 0L : a.getOffset();
    }

    private static String addr(Address a) {
        if (a == null) {
            return "";
        }
        return "0x" + Long.toHexString(a.getOffset());
    }

    private static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':
                    b.append("\\\"");
                    break;
                case '\\':
                    b.append("\\\\");
                    break;
                case '\n':
                    b.append("\\n");
                    break;
                case '\r':
                    b.append("\\r");
                    break;
                case '\t':
                    b.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    }
                    else {
                        b.append(c);
                    }
            }
        }
        return b.append("\"").toString();
    }
}
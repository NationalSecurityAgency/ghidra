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
// MemSliceExport.java
//
// Headless GhidraScript (-postScript) that exports per-block memory hashes so two
// headless runs of the same program can be compared byte for byte. The export is
// produced by ghidra.program.database.mem.MemSliceOracle, which reads every block
// through MemoryBlockDB.getBytes(long,byte[],int,int) -- the path under test -- and
// never writes the ghidra.db.nativeMem.enabled switch into the text, so a diff
// between a switch-off run and a switch-on run is a real defect.
//
// Script args (via analyzeHeadless -postScript ... <args>):
//   -out <path>      output JSON file (required; a bare first-arg path also works)
//
// Output shape (see docs/programdb/design/mem-slice-export.md):
//   {schema, sampling, blocks:[{blockId,name,start,length,initialized,subType,
//    readable,sha256,head,tail,sources:[{index,offset,length,subType,first,last}]}],
//    summary:{blocks,bytes,bytesRead,unreadable}}
//
// Progress lines: MEMSLICE_NATIVE on|off, MEMSLICE_UNREADABLE <count>, then
// MEMSLICE_DONE <path> <blocks> <bytesRead>.
//
// @category ProgramDB / Validation

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.mem.MemSliceOracle;

public class MemSliceExport extends GhidraScript {

    @Override
    public void run() throws Exception {
        String out = resolveOut(getScriptArgs());
        if (out == null) {
            println("ERROR: missing -out <path>");
            return;
        }

        MemSliceOracle.Result result = MemSliceOracle.export(currentProgram.getMemory());

        File file = new File(out);
        File parent = file.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        Files.write(file.toPath(),
            result.getJson().getBytes(StandardCharsets.UTF_8));

        println("MEMSLICE_NATIVE " + (result.isNativeSwitchOn() ? "on" : "off") + " served="
            + result.getNativeServedReads() + " nativeBytes=" + result.getNativeServedBytes());
        println("MEMSLICE_FALLBACK " + result.getFallbackWarnings());
        println("MEMSLICE_FILEBYTES_SKIPPED " + result.getFileBytesSkipped());
        println("MEMSLICE_UNREADABLE " + result.getUnreadableBlocks());
        println("MEMSLICE_DONE " + file.getAbsolutePath() + " " + result.getBlockCount() + " "
            + result.getBytesRead());
    }

    // ---------------------------------------------------------------- args

    /**
     * Resolves the output path: {@code -out <path>}, {@code -out=<path>}, or a bare first
     * non-dash argument.
     * @param args the script args
     * @return the trimmed path, or null when none was given
     */
    private static String resolveOut(String[] args) {
        String out = null;
        if (args == null) {
            return null;
        }
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a == null) {
                continue;
            }
            if ("-out".equals(a)) {
                if (i + 1 < args.length) {
                    out = args[++i];
                }
            }
            else if (a.startsWith("-out=")) {
                out = a.substring("-out=".length());
            }
            else if (!a.startsWith("-") && out == null) {
                out = a; // bare first-arg path
            }
        }
        if (out == null || out.trim().isEmpty()) {
            return null;
        }
        return out.trim();
    }
}

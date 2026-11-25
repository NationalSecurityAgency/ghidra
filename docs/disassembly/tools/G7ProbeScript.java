import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import java.nio.file.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

public class G7ProbeScript extends GhidraScript {
	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		String path = null;
		if (args != null) {
			for (int i = 0; i < args.length; i++) {
				if ("-g7out".equals(args[i]) && i + 1 < args.length) {
					path = args[i + 1];
					break;
				}
			}
			if (path == null) {
				for (int i = args.length - 1; i >= 0; i--) {
					if (args[i] != null && !args[i].isEmpty()) {
						path = args[i];
						break;
					}
				}
			}
		}
		if (path == null || path.isEmpty()) {
			path = System.getProperty("java.io.tmpdir") + "/g7-dump.txt";
		}
		List<String> lines = new ArrayList<>();
		for (Instruction insn : currentProgram.getListing().getInstructions(true)) {
			lines.add(insn.getAddress().toString() + "|" + insn.getMnemonicString() + "|" +
				insn.getLength() + "|" + insn.toString());
		}
		Files.write(Path.of(path), lines, StandardCharsets.UTF_8);
		// classpath probe (solidification recon)
		for (String e : System.getProperty("java.class.path").split(java.io.File.pathSeparator)) { if (e.contains("SoftwareModeling")) { println("[CP-PROBE] " + e); java.io.File fp = new java.io.File(e); if (fp.isFile()) { try (java.util.zip.ZipFile z = new java.util.zip.ZipFile(fp)) { for (String n : new String[]{"ghidra/app/plugin/processors/sleigh/FfiDisassemblerBackend.class","ghidra/app/plugin/processors/sleigh/SleighLanguage.class"}) { java.util.zip.ZipEntry ze = z.getEntry(n); println("[CP-PROBE] entry " + n + " => " + (ze==null?"ABSENT":(ze.getSize()+"B@"+new java.util.Date(ze.getTime()).toString()))); } } catch (Exception ex) { println("[CP-PROBE] zip read fail " + ex); } } } }
		println("[G7-PROBE] native_ok_calls=" + System.getProperty("g7.native_ok_calls", "<unset>")
			+ " forceFallback=" + Boolean.getBoolean("g7.forceFallback")
			+ " ffiEnabledProp=" + Boolean.getBoolean("ghidra.disassembly.ffiBackend.enabled")
			+ " instructions=" + lines.size() + " dump=" + path);
		println("[G7-PROBE] ctor.ffiEnabled=" + System.getProperty("g7.ctor.ffiEnabled", "<unset>")
			+ " ctor.backendLoaded=" + System.getProperty("g7.ctor.backendLoaded", "<unset>")
			+ " parse.branchEntered=" + System.getProperty("g7.parse.branchEntered", "<unset>"));
		println("[G7-PROBE] parse.rNull=" + System.getProperty("g7.parse.rNull", "<unset>")
			+ " rNotOk=" + System.getProperty("g7.parse.rNotOk", "<unset>")
			+ " rOk=" + System.getProperty("g7.parse.rOk", "<unset>")
			+ " exception=" + System.getProperty("g7.parse.exception", "<unset>"));
		println("[G7-PROBE] load.result=" + System.getProperty("g7.load.result", "<unset>")
			+ " isEnabled=" + System.getProperty("g7.load.isEnabled", "<unset>")
			+ " archMatch=" + System.getProperty("g7.load.archMatch", "<unset>"));
	}
}

// LS-2 code-M3 Task 10: cross-open mutation + save driver.
//
// Run as an analyzeHeadless -postScript after the program is opened. The script
// asserts the backend the caller intended (row codec / native table), writes a
// deterministic comment row through the public Listing API, commits it, and
// saves the program so a *different* backend has to read the row back on the
// next open. Nothing here knows the wire layout: the row body is produced by
// whichever encoder the switches selected.
//
// Usage:
//   CodeCrossOpenMutate.java <token> -expectRowCodec <true|false>
//                             [-expectNativeTable <true|false>]
//
// Prints one M3_CROSS_MUTATE line with the kernel row-codec counter delta so a
// caller can prove the write actually went through gn_code_*_encode.

import java.lang.reflect.Method;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;

public class CodeCrossOpenMutate extends GhidraScript {

	private static final String ROW_CODEC_PROP = "ghidra.db.nativeCodeRowCodec.enabled";
	private static final String NATIVE_TABLE_PROP = "ghidra.db.nativeTable.enabled";

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1) {
			throw new IllegalArgumentException(
				"usage: CodeCrossOpenMutate.java <token> -expectRowCodec <true|false>");
		}
		String token = args[0];
		boolean expectRowCodec = Boolean.parseBoolean(option(args, "-expectRowCodec", "false"));
		boolean expectNativeTable =
			Boolean.parseBoolean(option(args, "-expectNativeTable", Boolean.toString(expectRowCodec)));

		boolean rowCodec = Boolean.parseBoolean(System.getProperty(ROW_CODEC_PROP, "false"));
		if (rowCodec != expectRowCodec) {
			throw new AssertionError("row codec switch " + ROW_CODEC_PROP + "=" + rowCodec +
				", expected " + expectRowCodec);
		}
		boolean nativeTable = Boolean.parseBoolean(System.getProperty(NATIVE_TABLE_PROP, "false"));
		if (nativeTable != expectNativeTable) {
			throw new AssertionError("native table switch " + NATIVE_TABLE_PROP + "=" + nativeTable +
				", expected " + expectNativeTable);
		}

		long encodesBefore = rowCodecCounter("encodes");
		long decodesBefore = rowCodecCounter("decodes");

		Address address = currentProgram.getMinAddress();
		if (address == null) {
			throw new AssertionError("program has no address");
		}
		Listing listing = currentProgram.getListing();
		int tx = currentProgram.startTransaction("M3-10 cross-open mutation");
		try {
			listing.setComment(address, CommentType.EOL, token);
			listing.setComment(address, CommentType.PRE, token + "-pre");
		}
		finally {
			currentProgram.endTransaction(tx, true);
		}
		if (!token.equals(listing.getComment(CommentType.EOL, address)) ||
			!(token + "-pre").equals(listing.getComment(CommentType.PRE, address))) {
			throw new AssertionError("comment read-back failed after write");
		}

		// GhidraScript keeps a transaction open around run(); commit it before save.
		end(true);
		currentProgram.save("M3-10 cross-open " + token, monitor);

		long encodesAfter = rowCodecCounter("encodes");
		long decodesAfter = rowCodecCounter("decodes");
		println("M3_CROSS_MUTATE PASS token=" + token +
			" rowCodec=" + rowCodec +
			" nativeTable=" + nativeTable +
			" encodes=" + (encodesAfter - encodesBefore) +
			" decodes=" + (decodesAfter - decodesBefore) +
			" program=" + currentProgram.getName());
	}

	private static String option(String[] args, String name, String fallback) {
		for (int i = 0; i + 1 < args.length; i++) {
			if (name.equals(args[i])) {
				return args[i + 1];
			}
		}
		return fallback;
	}

	/**
	 * Kernel row-codec counters, or -1 when the class is absent (an older build).
	 * The class is package-private, so the counters are read reflectively.
	 */
	private long rowCodecCounter(String name) {
		try {
			Class<?> codec = Class.forName("db.NativeCodeRowCodec", false,
				currentProgram.getClass().getClassLoader());
			Method method = codec.getDeclaredMethod(name);
			method.setAccessible(true);
			return ((Number) method.invoke(null)).longValue();
		}
		catch (ReflectiveOperationException | RuntimeException e) {
			return -1;
		}
	}
}

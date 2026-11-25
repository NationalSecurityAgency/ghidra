# Mnemonic token fix (listing face)

2026-11-26 · one file, constructor only.

## Why

N1 hybrid passes C++ `printAssembly()` text ("MOV EBX,ECX") via `FfiDecodedResult.mnemonic`,
and `FfiBackedInstructionPrototype.getMnemonic()` (:80-82) returned it verbatim. The Java
baseline `getMnemonicString()` yields only the token ("MOV"); the oracle hook `emitFfi` already
aligns on `firstToken` (`docs/disassembly/tools/DisasmOracleCaptureScript.java:267`). With the
backend default-on, the listing face must match Java semantics or every consumer diverges.

## Diff — FfiBackedInstructionPrototype.java @@ -60,7 +60,13 @@

```diff
 		this.nativeLength = nativeResult.length;
-		this.nativeMnemonic = nativeResult.mnemonic;
+		// The native mnemonic field carries the full printAssembly() text (e.g.
+		// "MOV EBX,ECX"). The listing face exposes only the first whitespace
+		// delimited token (e.g. "MOV") so it matches Java getMnemonicString()
+		// semantics; operand formatting stays in the Java display path.
+		String nativeAssembly = nativeResult.mnemonic;
+		this.nativeMnemonic =
+			(nativeAssembly == null) ? null : nativeAssembly.trim().split("\\s+")[0];
 		this.nativeFlowType = mapFlowType(nativeResult.flowType);
```

Field name, getters, other methods unchanged; `null` stays `null`, whitespace-only → `""`.

## Compile

JDK 25.0.5 `javac -proc:none -nowarn`, main-repo classpath = 91 `build/classes/java/main` dirs
+ 170 `lib`/`flatRepo` jars (261 entries), `-d %TEMP%\mnem_token_javac`. **exit 0**, class 7813 B
in temp dir; `build/classes` untouched.

## Honest caveat

The listing face is now token-only, but the historical 8/8 baseline in `docs/disassembly/tools/`
is an **emitFfi direct-face** product — it does not prove listing-face equivalence. Re-capture +
re-compare of the listing face still required (headless collection owned by the coordinator;
not run here).

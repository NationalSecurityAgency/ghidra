# ProgramDB L0 — Source Reconnaissance Findings

Read-only reconnaissance for the L0 storage migration (db.buffers → Rust behind a Java FFM facade, `.gbf` V1 byte-compatible).
Repo: `D:\prog\github\ghidra`. No product code was modified. Every claim below is cited to `file:line` in the current working tree.

Reference open questions: `docs/programdb/design/l0-abi-draft.md:223-232` (§4 table Q1–Q6).

---

## R1 — Which concrete classes do LOCAL (non-shared) projects use, and is that path exercised on day 1?

### The dispatch point

`LocalFolderItem` captures the file system's versioning flag once, at construction:

- `Ghidra/Framework/FileSystem/src/main/java/ghidra/framework/store/local/LocalFolderItem.java:56` — `final boolean isVersioned;`
- `Ghidra/Framework/FileSystem/src/main/java/ghidra/framework/store/local/LocalFolderItem.java:75` — `this.isVersioned = fileSystem.isVersioned();`
- `Ghidra/Framework/FileSystem/src/main/java/ghidra/framework/store/local/LocalFolderItem.java:97` — same assignment in the second constructor.

`LocalDatabaseItem` then branches on that flag in all four lifecycle paths:

| Path | Versioned | Non-versioned |
|---|---|---|
| ctor (existing item) | `LocalDatabaseItem.java:73-77` → `new VersionedDatabase(getDataDir(), versionedDbListener)` (`:75`) | `LocalDatabaseItem.java:78-82` → `new PrivateDatabase(getDataDir())` (`:79`) |
| ctor (copy/import) | `LocalDatabaseItem.java:126-131` → `new VersionedDatabase(...)` (`:128`) | `LocalDatabaseItem.java:132-137` → `new PrivateDatabase(getDataDir(), srcFile, resetDatabaseId, monitor)` (`:134`) |
| `create()` | `LocalDatabaseItem.java:253-260` → `VersionedDatabase.createVersionedDatabase(...)` (`:258`) | `LocalDatabaseItem.java:261-274` → `PrivateDatabase.createDatabase(...)` (`:262`) |
| `open()` | `LocalDatabaseItem.java:548-550` → `versionedDb.openBufferFile(LATEST_VERSION, -1)` (`:549`) | `LocalDatabaseItem.java:551` → `privateDb.openBufferFile()` |
| `openForUpdate()` | `LocalDatabaseItem.java:568-581` → `versionedDb.openBufferFileForUpdate(checkoutId)` (`:572`) | `LocalDatabaseItem.java:582` → `privateDb.openBufferFileForUpdate()` |

Fields: `LocalDatabaseItem.java:41-43` (`privateDb`, `versionedDb`, `versionedDbListener`).

### Why a local (non-shared) project takes the non-versioned branch

The flag originates in the project's private file system, not in the database:

- `Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DefaultProjectData.java:538-560` — `getPrivateFileSystem(...)` ends with
  `fileSystem = LocalFileSystem.getLocalFileSystem(fileSystemDir.getAbsolutePath(), create, false, !isInWritableProject, true);` (`:558-559`) — third argument `isVersioned = false`.
- `Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DefaultProjectData.java:417-430` — `createVersionedFileSystem()` passes `true` (`:427-428`); `Ghidra/Framework/Project/src/main/java/ghidra/framework/data/DefaultProjectData.java:444-466` — `getVersionedFileSystem(...)` passes `true` (`:465-466`). Versioned file systems exist only for shared projects (`RemoteFileSystem`, `:418-421`) or a versioned data folder.
- Signature: `Ghidra/Framework/FileSystem/src/main/java/ghidra/framework/store/local/LocalFileSystem.java:95-97` — `getLocalFileSystem(String rootPath, boolean create, boolean isVersioned, boolean readOnly, boolean enableAsyncronousDispatching)`; stored at `:174-182` (`this.isVersioned = isVersioned;` `:182`); default ctor forces `false` at `:198-200`; accessor `:283-284`.

### PrivateDatabase: LocalManagedBufferFile, no version file

- `Ghidra/Framework/FileSystem/src/main/java/ghidra/framework/store/db/PrivateDatabase.java:27` — javadoc "`PrivateDatabase` corresponds to a non-versioned database."; `:29` — `public class PrivateDatabase extends Database`.
- `:119-133` `createDatabase(...)` → `new LocalManagedBufferFile(bufferSize, db.bfMgr, -1)` (`:124`).
- `:149-153` `openBufferFile()` → `new LocalManagedBufferFile(bfMgr, false, -1, -1)` (`:151`).
- `:160-167` `openBufferFileForUpdate()` → `new LocalManagedBufferFile(bfMgr, true, -1, -1)` (`:165`); refuses with `IOException("Update use not permitted")` at `:162` when `!updateAllowed`.
- `:140-142` `setIsCheckoutCopy(boolean)` — the only way `isCheckOutCopy` becomes true.

So the class instantiated on day 1 is `LocalManagedBufferFile`, and the `minChangeDataVer`/`checkoutId` arguments are both `-1`.

### Where the version-file / ChangeMap machinery actually lives

- `Ghidra/Framework/DB/src/main/java/db/Database.java:44-50` — `DATABASE_FILE_PREFIX "db."`, `VERSION_FILE_PREFIX "ver."`, `CHANGE_FILE_PREFIX "change."`, `CUMULATIVE_CHANGE_FILENAME`, `CUMULATIVE_MODMAP_FILENAME`.
- `Database.java:96-105` (and `:112-116`) — non-versioned constructors: `this(dbDir, false, create)` (`:98`), `bfMgr = new DBBufferFileManager()` (`:99` / `:114`), `scanFiles(false)` (`:101` / `:115`).
- `Database.java:415-482` — `DBBufferFileManager`:
  - `getVersionFile(int)` → `return null;` (`:429-431`)
  - `getChangeMapFile()` → `CUMULATIVE_MODMAP_FILENAME` **only if** `isCheckOutCopy`, else `null` (`:434-439`)
  - `getChangeDataFile(int)` → `CUMULATIVE_CHANGE_FILENAME` **only if** `isCheckOutCopy`, else `null` (`:442-447`)
- `Database.java:173-177` / `:188-195` — the generic `open`/`openForUpdate` also return `new LocalManagedBufferFile(bfMgr, false/true, -1, -1)`.
- `Ghidra/Framework/FileSystem/src/main/java/ghidra/framework/store/db/VersionedDatabase.java:34` — `public class VersionedDatabase extends Database`; `:54` `super(dbDir, true, create)`; `:56` `bfMgr = new VerDBBufferFileManager();`; `:57` `scanFiles(true)`.
- `VersionedDatabase.java:455-485` — `VerDBBufferFileManager`: `getVersionFile(int)` → `ver.<n>.gbf` (`:471-474`), `getChangeDataFile(int)` → `change.<n>.gbf` (`:477-480`), `getChangeMapFile()` → `null` (`:483-485`).
- `VersionedDatabase.java:297-310` / `:342-353` — pass `minChangeDataVer` and a real `checkoutId` (`:347` from `verDBListener.getCheckoutVersion(checkoutId)`).

### Nuance that matters for the facade

`LocalManagedBufferFile`'s own javadoc says it "supports both save-as and save operations" and adds "support ... for associated files which facilitate versioning (e.g., ChangeMapFile, VersionFile, and changed data files)": `Ghidra/Framework/DB/src/main/java/db/buffers/LocalManagedBufferFile.java:25-34`. That code is present in the class used by ordinary local projects — but it is **inert** there, because every entry point that would supply those files is `DBBufferFileManager` returning `null` (`Database.java:429-447`) with `minChangeDataVer = -1` and `checkoutId = -1`. The older-version constructor that builds a `VersionFileHandler` is only reached from `VersionedDatabase.openBufferFile(...)` (`VersionedDatabase.java:308` → `LocalManagedBufferFile.java:217-236`, handler built at `:225`).

### CONCLUSION R1

Ordinary **local (non-shared)** Ghidra projects use **`PrivateDatabase` + `LocalManagedBufferFile` over `DBBufferFileManager`**, with `minChangeDataVer = -1` and `checkoutId = -1` (`LocalDatabaseItem.java:78-82`, `:261-274`, `:551`, `:582`; `PrivateDatabase.java:124`, `:151`, `:165`; `Database.java:99`, `:415-447`). They do **not** create or read version files (`ver.*.gbf`) or ChangeMap/change-data files on day 1. `VersionedDatabase` + `VerDBBufferFileManager` is reached only when `fileSystem.isVersioned()` is true (`LocalDatabaseItem.java:73`, `:253`, `:548`, `:568`; `VersionedDatabase.java:56`), i.e. shared projects / explicitly versioned folders (`DefaultProjectData.java:417-430`, `:444-466`). The class-level caveat: the day-1 object is a `LocalManagedBufferFile`, so its save/pre-save path must be covered — but the *version-file/ChangeMap* subsystem is not on the day-1 code path for local projects.

---

## Q1 — Container and iteration order of `getParameterNames()`

### Evidence

- `Ghidra/Framework/DB/src/main/java/db/buffers/LocalBufferFile.java:110` — `private Hashtable<String, Integer> userParms = new Hashtable<>();`
- `LocalBufferFile.java:332-341` —
  ```java
  public String[] getParameterNames() {
      ArrayList<String> list = new ArrayList<>();
      Enumeration<String> it = userParms.keys();
      while (it.hasMoreElements()) { list.add(it.nextElement()); }
      String[] names = new String[list.size()];
      list.toArray(names);
      return names;
  }
  ```
  (`:334` `userParms.keys()`, `:335-337` enumeration loop, `:338-340` array conversion.)
- Consumers of that order:
  - `LocalBufferFile.java:525-537` — `writeHeader()` does `String[] parmNames = getParameterNames();` (`:525`), `raf.writeInt(parmNames.length)` (`:526`), then writes each `nameLen`/`name`/`value` in array order (`:528-537`).
  - `LocalBufferFile.java:1078` — `copyFile` reads `srcFile.getParameterNames()` in the same order.
- The on-disk layout that order determines: `LocalBufferFile.java:72-76` — "User-defined parameter count (4,int)" then per parameter "Parm name length (4,int) / Parm name (?,char[]) / Parm value (4,int)".
- Related mutators: `:318-324` `setParameter` (`userParms.put` `:323`), `:326-329` `clearParameters` (`userParms.clear()` `:328`).

### CONCLUSION Q1

The container is a **`java.util.Hashtable<String,Integer>`, not a `LinkedHashMap` or `TreeMap`** (`LocalBufferFile.java:110`). `getParameterNames()` returns keys in **`Hashtable.keys()` enumeration order** (`:332-341`), which is hash-bucket order — **neither insertion order nor sorted order**, and **not guaranteed stable** across runs/JDKs (it is only repeatable for an identical key set on an identical JDK). `writeHeader` emits parameters in exactly that array order (`:525-537`), so **byte-exact `.gbf` reproduction requires the Rust side to consume the order the Java facade hands it, never to re-derive or sort it**. This is the G2 byte-exactness risk flagged at `docs/programdb/design/l0-abi-draft.md:227`.

---

## Q2 — `freeIndexes` order semantics (stack vs queue) and what the header records

### Evidence — in-memory representation

- `LocalBufferFile.java:119` — `private int[] freeIndexes = new int[0];`
- `LocalBufferFile.java:348-352` —
  ```java
  public void setFreeIndexes(int[] indexes) {
      freeIndexes = indexes.clone();
      Arrays.sort(freeIndexes);
  }
  ```
  → **always stored ascending** (`:351`).
- `LocalBufferFile.java:343-346` — `getFreeIndexes()` returns `freeIndexes.clone()` (ascending).

### Evidence — write path

- `LocalBufferFile.java:502-538` `writeHeader()`:
  ```java
  int prev = -1;
  for (int index : freeIndexes) { putFreeBlock(index, prev); prev = index; }   // :509-513
  ...
  raf.writeInt(prev);                                                        // :522
  ```
  With `freeIndexes` ascending `[a0 < a1 < ... < a(n-1)]`, block `a0` gets `nextFreeIndex = -1`, `a1` gets `a0`, … and `prev` ends as `a(n-1)`.
- `LocalBufferFile.java:577-592` `putFreeBlock(int index, int nextFreeIndex)` — writes `EMPTY_BUFFER` (`:590`) then `raf.writeInt(nextFreeIndex)` (`:591`); grows `bufferCount` when `index == bufferCount` (`:583-585`); rejects `index > bufferCount` with `EOFException("Free buffer index too large (" + index + " > " + bufferCount + ")")` (`:579-582`).
- `LocalBufferFile.java:99` — `EMPTY_BUFFER = 0x01`; `:93` — `BUFFER_PREFIX_SIZE = 5`; on-disk prefix layout `:82-86` ("Flags (1,byte) … DataBuffer ID (4,int) if not empty, or next empty buffer index if empty (-1 indicates last empty buffer)").

### Evidence — read path

- `LocalBufferFile.java:543-568` `buildFreeIndexList(int firstFreeBufferIndex)`: walks `nextIndex = firstFreeBufferIndex` (`:546`), appends each visited index (`:550`), reads the block prefix and follows `nextIndex = raf.readInt()` (`:556-560`), throwing `IOException("Corrupt file")` if the `EMPTY_BUFFER` bit is clear (`:557-559`); finally `setFreeIndexes(newFreeIndexes)` (`:567`) — which re-sorts ascending.
- `LocalBufferFile.java:479` — the header's first-free value is read into `firstFreeBufferIndex` and passed to `buildFreeIndexList` at `:495`.
- Consumer of the in-memory array: `Ghidra/Framework/DB/src/main/java/db/buffers/IndexProvider.java:44-49` pushes `freeIndexes` in given (ascending) order onto `java.util.Stack<Integer> freeIndexStack` (`:31`, `:47`); `allocateIndex()` pops (`:71-76`, `:75` `freeIndexStack.pop()`), i.e. **largest index is reused first** (LIFO).
- Producer: `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:2028` — `outFile.setFreeIndexes(indexProvider.getFreeIndexes());` (after streaming, per comment `:2025-2027`); `IndexProvider.java:138-144` returns the stack contents bottom→top.

### CONCLUSION Q2

Two different orders coexist, and both are load-bearing:

1. **In-memory `freeIndexes` is a sorted-ascending `int[]`** — `setFreeIndexes` sorts unconditionally (`LocalBufferFile.java:348-352`), and `buildFreeIndexList` re-sorts after walking the file (`:567`).
2. **On disk it is a LIFO/stack chain**: `writeHeader` links each free block to the next-**smaller** free index and terminates with `-1` (`:509-513`), and the header's **first-free index field records the LAST element written = the LARGEST free index** (`:522`). The file layout field is "First free block index (4,int)" (`:71`).

This is self-consistent with allocation order: `IndexProvider` pushes ascending and pops from the top (`IndexProvider.java:44-49`, `:71-76`), so the largest index is consumed first — matching the chain head. The Rust implementation must therefore write the header's first-free pointer as **max(freeIndexes)**, emit the chain in **descending** order, and keep the in-memory array **ascending**. Note the doc-vs-code subtlety at `BufferMgr.java:2028`: the array handed to `setFreeIndexes` is in stack order (bottom→top), but the sort at `LocalBufferFile.java:351` makes the distinction unobservable on disk.

---

## Q3 — `BufferMgr` exception conditions and messages (brief)

Source: `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java`.

`IllegalStateException` — exactly one site:
- `:710` `"pre-cache thread already active"` (in `startPreCacheIfNeeded`, `:708-711`).

`IllegalArgumentException`:
- `:1788` `"Buffer size mismatch"` (in `setDBVersionedSourceFile`)
- `:1923` `"Empty buffer file must be provided"` (in `saveAs`, `:1922-1924`)

`IOException` (message → line):
- `:240` `"Unable to re-initialize buffer cache while in-use"` (`initializeCache`, guard `lockCount != 0`)
- `:629` `"Out of cache buffer space"` (`getCacheBuffer`, cache limit exceeded)
- `:810` `"Invalid buffer"` (`getBufferNode` with `sourceFile == null`)
- `:831` `"Locked buffer: " + id`
- `:915` `"Invalid or locked buffer"`
- `:966`, `:1001`, `:1157`, `:1483`, `:1655`, `:1792`, `:1838`, `:1919` `"Corrupted BufferMgr state"`
- `:972` `"Invalid buffer: " + id`
- `:1796` `"Attempted checkout update while buffers are locked"`
- `:1834` `"Save not allowed"` (`save`, when `!(sourceFile instanceof ManagedBufferFile)`)
- `:1842` `"Attempted save while buffers are locked"`
- `:1864` `"Save not allowed"` (`getSaveFile()` returned null)
- `:1927` `"Attempted saveAs while buffers are locked"`

**Doc/code mismatch worth recording:** the `save(...)` javadoc states "If the buffer manager was not instantiated with a source file an IllegalStateException will be thrown" (`:1817-1818`), but the implementation throws `IOException("Save not allowed")` (`:1833-1834`). The ABI error-code table (`docs/programdb/design/l0-abi-draft.md:229`, mapping `-7 GN_E_ILLEGAL_STATE`) must follow the **code**, not the javadoc.

CONCLUSION Q3: `IllegalStateException` is reachable only from the pre-cache thread guard (`:710`); every other failure is `IOException` (plus two `IllegalArgumentException` guards at `:1788`/`:1923`). Facade error mapping should treat `"Corrupted BufferMgr state"` (`:966` et al.) as the generic corruption code and `"Save not allowed"` as an `IOException`, despite the javadoc.

---

## Q4 — Must `BufferMgr(BufferFile)` accept non-native `BufferFile` implementations? (brief)

- Constructors are typed to the interface: `BufferMgr.java:178` `public BufferMgr(BufferFile sourceFile)`, `:190` `public BufferMgr(BufferFile sourceFile, long approxCacheSize, int maxUndos)`, private `:203-212` — only `getIndexCount()`, `getFreeIndexes()`, `getBufferSize()` are used (`:208-211`).
- But `save(...)` hard-requires `sourceFile instanceof ManagedBufferFile` (`:1833-1834`) and special-cases `instanceof LocalManagedBufferFile` for monitor-aware `getSaveFile(monitor)` vs remote `getSaveFile()` (`:1853-1862`).
- `setDBVersionedSourceFile(LocalManagedBufferFile)` requires `sourceFile instanceof LocalManagedBufferFile` and otherwise throws `UnsupportedOperationException` (`:1783-1786`).
- Remote/non-native sources are expected and pre-cached: `startPreCacheIfNeeded` only acts when `sourceFile instanceof BufferFileAdapter` and `isRemote()` (`:708-718`), using `sourceAdapter.getInputBlockStream(TaskMonitor.DUMMY)` (`:740-741`).

CONCLUSION Q4: the **constructor** accepts any `BufferFile` (including `BufferFileAdapter`-wrapped remote files), but **save and versioned-source operations do not** — they require `ManagedBufferFile` / `LocalManagedBufferFile` (`:1833`, `:1783`). For L0 the practical answer is the draft's: route non-native sources to the Java backend rather than building a Rust upcall adapter (`docs/programdb/design/l0-abi-draft.md:230`). Marked *not investigated in depth* beyond these sites.

---

## Q5 — Are `LocalBufferFile` protected/package members used by subclasses? (brief)

`LocalManagedBufferFile.java:34` — `public class LocalManagedBufferFile extends LocalBufferFile implements ManagedBufferFile`. It depends on:

- **package-private hook** `putFreeBlock(int,int)`: `LocalBufferFile.java:577` (`void putFreeBlock`), overridden at `LocalManagedBufferFile.java:263-273` with `super.putFreeBlock(index, nextFreeIndex)` (`:268`) plus `versionBufferIfNeeded(index)` (`:266`) and `changeMap.bufferChanged(index, true)` (`:270-272`).
- **public/protected base operations via `super`**: `super.get(...)` (`:311`), `super.put(...)` (`:328`), `super.setReadOnly()` (`:375`), `super.close()` (`:410`), `super.delete()` (`:442`), `super.getInputBlockStream()` (`:1010`).
- **inherited inner classes**: `LocalManagedOutputBlockStream extends LocalOutputBlockStream` (`:962`), returned from `getOutputBlockStream(int)` (`:995-996`); `getInputBlockStream()` (`:1005-1010`) and `getInputBlockStream(byte[] changeMapData)` (`:1019-1020`).
- Base state it relies on: `LocalBufferFile.java:137` `private volatile LocalOutputBlockStream activeOutputBlockStream`, `:142-143` `InputBlockStreamFactory`.

CONCLUSION Q5: **yes** — the subclass depends on the package-private `putFreeBlock` hook and on the inherited `LocalOutputBlockStream` / `LocalBufferInputBlockStream` inner classes (`LocalManagedBufferFile.java:263-273`, `:962-996`, `:1005-1020`). A Rust facade must either preserve those extension points or keep `LocalManagedBufferFile` in Java delegating base operations to native. Marked *not investigated in depth* beyond these sites.

---

## Q6 — Must `InputBlockStream` / `OutputBlockStream` be native? (brief)

- Base accessors: `LocalBufferFile.java:945-946` `getInputBlockStream()` (via `inputBlockStreamFactory`, `:142-143`), `:955-956` `getOutputBlockStream(int blockCount)` → `new LocalOutputBlockStream(blockCount)`.
- Static factories that dispatch on the `BufferFile` implementation: `LocalBufferFile.java:968-981` (`BufferFileAdapter` → `getInputBlockStream(monitor)`, `LocalBufferFile` → direct), `:992-1005` (changeMap variants), `:1021-1031` (`getOutputBlockStream(BufferFile, int, TaskMonitor)`).
- Used by `copyFile`: `LocalBufferFile.java:1062-1067`.
- Used by save: `BufferMgr.java:2004-2005` — `LocalBufferFile.getOutputBlockStream(outFile, bufCount, monitor)`.
- Implementations: `LocalBufferFile.java:1157` `LocalBufferInputBlockStream`, `:1230` `LocalFileInputBlockStream`, `:1296` `LocalRandomInputBlockStream`, `:1391` `LocalOutputBlockStream`; factory interface `:1542-1543`, default `:1549-1555`.
- Remote path deliberately refuses direct streams and uses handles: `Ghidra/Features/GhidraServer/src/main/java/ghidra/server/remote/RemoteBufferFileImpl.java:327-333` (`throw new IOException("use of InputBlockStreamHandle required")` / `"use of OutputBlockStreamHandle required"`), `:337-369`; adapters `Ghidra/Framework/DB/src/main/java/db/buffers/BufferFileAdapter.java:156-186`, `ManagedBufferFileAdapter.java:91-102`.

CONCLUSION Q6: streams are **not required to be native**. They are needed by save/copyFile and by GhidraServer transfer, but the static factories already branch per implementation (`LocalBufferFile.java:968-1031`), so keeping streams in Java and emulating them over native `get`/`put` is viable for local L0 — the draft's L0-a suggestion (`docs/programdb/design/l0-abi-draft.md:232`). A native handle would additionally need a branch in those factories. Marked *not investigated in depth* beyond these cites.

---

## step 3 scope impact

**`LocalBufferFile` alone does NOT suffice for local projects, but `VersionFile`/`ChangeMap` are NOT required on MVP day 1.** The day-1 local path is `LocalDatabaseItem` → `PrivateDatabase` → **`LocalManagedBufferFile`** (`LocalDatabaseItem.java:79`, `:262`, `:551`, `:582`; `PrivateDatabase.java:124`, `:151`, `:165`), i.e. a `LocalBufferFile` subclass whose save/pre-save and `putFreeBlock` override are on the hot path (`LocalManagedBufferFile.java:263-273`, `:311`, `:328`, `:995-1020`). Version files and ChangeMap/change-data files are inert for ordinary local projects because `DBBufferFileManager` returns `null` for them (`Database.java:429-447`) and both `minChangeDataVer` and `checkoutId` are `-1`. Therefore step 3 must cover `LocalBufferFile` **plus** `LocalManagedBufferFile`'s save semantics (and the `putFreeBlock`/block-stream extension points it overrides), while `VersionFile`/`ChangeMap` can stay out of the MVP and remain Java-only behind `VerDBBufferFileManager` (`VersionedDatabase.java:455-485`) until shared/versioned projects are tackled.
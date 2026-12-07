import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.*;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.*;
import java.lang.reflect.Field;
import java.util.*;

public class FileBytesSparseness extends GhidraScript {
	private static Object field(Object o, String name) throws Exception {
		Class<?> c = o.getClass();
		while (c != null) {
			try {
				Field f = c.getDeclaredField(name);
				f.setAccessible(true);
				return f.get(o);
			}
			catch (NoSuchFieldException e) {
				c = c.getSuperclass();
			}
		}
		throw new NoSuchFieldException(name + " in " + o.getClass());
	}

	@Override
	public void run() throws Exception {
		Memory mem = currentProgram.getMemory();
		Map<Long, FileBytes> seen = new LinkedHashMap<Long, FileBytes>();
		int subBlocks = 0, nonZeroBase = 0;
		for (MemoryBlock b : mem.getBlocks()) {
			for (MemoryBlockSourceInfo si : b.getSourceInfos()) {
				Optional<FileBytes> opt = si.getFileBytes();
				if (opt == null || !opt.isPresent()) {
					continue;
				}
				FileBytes fb = opt.get();
				long base = si.getFileBytesOffset();
				subBlocks++;
				if (base != 0) {
					nonZeroBase++;
				}
				if (seen.putIfAbsent((Long) field(fb, "id"), fb) == null) {
					println("FBSPARSE seen fb=" + field(fb, "id") + " size=" + fb.getSize());
				}
				println("FBSPARSE sub block=" + b.getName() + " len=" + si.getLength() + " base=" + base);
			}
		}
		println("FBSPARSE summary subBlocks=" + subBlocks + " nonZeroBase=" + nonZeroBase
			+ " distinctFileBytes=" + seen.size());
		for (FileBytes fb : seen.values()) {
			Object original = field(fb, "originalBuffers");
			Object layered = field(fb, "layeredBuffers");
			int layers = java.lang.reflect.Array.getLength(layered);
			println("FBSPARSE fb=" + field(fb, "id") + " size=" + fb.getSize() + " layers=" + layers);
			for (int i = 0; i < layers; i++) {
				Object lay = java.lang.reflect.Array.get(layered, i);
				Object ori = java.lang.reflect.Array.get(original, i);
				Object layChain = field(lay, "buf");
				int[] table = (int[]) field(layChain, "dataBufferIdTable");
				int allocated = 0;
				for (int id : table) {
					if (id >= 0) {
						allocated++;
					}
				}
				Object oriChain = field(ori, "buf");
				int[] otable = (int[]) field(oriChain, "dataBufferIdTable");
				int oalloc = 0;
				for (int id : otable) {
					if (id >= 0) {
						oalloc++;
					}
				}
				println("FBSPARSE fb=" + field(fb, "id") + " layer=" + i
					+ " layeredId=" + layChain.getClass().getMethod("getId").invoke(layChain) + " slots=" + table.length + " allocated=" + allocated
					+ " originalId=" + oriChain.getClass().getMethod("getId").invoke(oriChain) + " slots=" + otable.length + " allocated=" + oalloc);
			}
		}
		println("FBSPARSE done");
	}
}








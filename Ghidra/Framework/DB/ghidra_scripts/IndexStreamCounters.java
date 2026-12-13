// IndexStreamCounters.java — 在**同一个进程**结束时打印内核索引流的四个计数。
//
// 为什么需要它：端到端周期（import + analysis）里开关是否真的被走到，只能靠计数证明；
// 只看墙钟无法区分「内核更快」和「内核没被调用」。
//
//   COUNTERS servedRows=<n> unsupportedIterators=<n> fallbackWarnings=<n>
//   REFUSAL REASON|COLUMN <key> count=<n>
//   SCRIPT elapsedSeconds=<d> program=<name> addressMapKeys=<n>

import db.NativeIndexFieldIterator;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;

public class IndexStreamCounters extends GhidraScript {

	@Override
	public void run() throws Exception {
		long started = System.nanoTime();
		long keys = 0;
		String name = "<none>";
		if (currentProgram != null) {
			name = currentProgram.getName();
			if (currentProgram instanceof ProgramDB) {
				// 只数地址数：不构造索引迭代器，避免把测量本身算进流量。
				keys = currentProgram.getMemory().getNumAddresses();
			}
		}
		// deleteRefused() 在 db.NativeIndexFieldIterator 里是包私有的，脚本（默认包）取不到，
		// 所以这里只报三个公开计数；delete 拒绝数由 verify-index-stream.ps1 的 KROWS 行给。
		println("COUNTERS servedRows=" + NativeIndexFieldIterator.servedRows() +
			" pointQueries=" + NativeIndexFieldIterator.pointQueries() +
			" maintenanceWrites=" + NativeIndexFieldIterator.maintenanceWrites() +
			" unsupportedIterators=" + NativeIndexFieldIterator.unsupportedIterators() +
			" fallbackWarnings=" + NativeIndexFieldIterator.fallbackWarnings());
		for (String line : NativeIndexFieldIterator.unsupportedBreakdown().split("\n")) {
			if (!line.isEmpty()) {
				println("REFUSAL " + line);
			}
		}
		println("SCRIPT elapsedSeconds=" +
			String.format(java.util.Locale.ROOT, "%.3f", (System.nanoTime() - started) / 1e9) +
			" program=" + name + " addressMapKeys=" + keys);
	}
}

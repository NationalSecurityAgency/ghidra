// Prints in-process NativeIndexFieldIterator audit counters at end of a leg.
// Usage: -postScript AuditCounters.java <tag>
import db.NativeIndexFieldIterator;
import ghidra.app.script.GhidraScript;

public class AuditCounters extends GhidraScript {

	@Override
	public void run() throws Exception {
		println("AUDIT servedRows=" + NativeIndexFieldIterator.servedRows()
			+ " pointQueries=" + NativeIndexFieldIterator.pointQueries()
			+ " maintenanceWrites=" + NativeIndexFieldIterator.maintenanceWrites()
			+ " fallbackWarnings=" + NativeIndexFieldIterator.fallbackWarnings()
			+ " unsupportedIterators=" + NativeIndexFieldIterator.unsupportedIterators());
	}
}

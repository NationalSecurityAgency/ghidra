// LS-4 M1 收益测量：`AddressIndexKeyIterator` 的初始化（构造）与扫描（遍历）耗时。
//
// 为什么要单独测这两个数：`LS-4` 的存在理由是性能分桶里的「索引迭代器初始化 13.51 s」
// 与「索引扫描 4.94 s」（`design/l2-planning-assessment.md:157`）。逐行结果已经由
// `verify-index-stream.ps1` 证明一致，但开关默认关、产品路径未启用，所以**收益**还没有
// 任何证据。本脚本把同一个迭代器在 OFF/ON 两种模式下交替跑，直接量这两段。
//
//   TIMING id=<table>#<col> mode=<OFF|ON> round=<n> initMs=<d> scanMs=<d> rows=<n>
//   SUMMARY id=<table>#<col> mode=<OFF|ON> initMedianMs=<d> scanMedianMs=<d> rows=<n>
//   TOTALS mode=<OFF|ON> columns=<n> initMedianMs=<d> scanMedianMs=<d> rows=<n>
//   VERDICT rowsEqual=<true|false> columns=<n> servedOn=<n> fallbackOn=<n> unsupportedOn=<n>
//
// 参数：rounds（默认 5）、table 名过滤子串（可选，空=全部）。
// 口径：init = 构造 `AddressIndexKeyIterator` 的耗时；scan = 之后排空全部行的耗时。
// 两个模式都在**同一进程**内切换 `ghidra.db.nativeL2IndexRow.enabled`
// （`NativeIndexFieldIterator.isEnabled()` 每次调用读属性，所以可以运行时切）。
// 每个候选先跑一轮预热（不计入），正式轮按 OFF/ON 交替顺序，抵消缓存与 JIT 漂移。

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import db.DBHandle;
import db.Field;
import db.LongField;
import db.NativeIndexFieldIterator;
import db.Table;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressIndexKeyIterator;
import ghidra.program.database.map.AddressMap;
import ghidra.program.model.address.AddressSetView;

public class IndexStreamTiming extends GhidraScript {

	private static final String PROP = "ghidra.db.nativeL2IndexRow.enabled";

	/** 一次样本：构造函数耗时、排空耗时、行数、异常原因（null=正常）。 */
	private static final class Sample {
		double initMs;
		double scanMs;
		long rows;
		String reason;
	}

	private static Sample measure(Table table, int column, AddressMap addrMap,
			AddressSetView addrSet, String mode) {
		System.setProperty(PROP, "ON".equals(mode) ? "true" : "false");
		Sample s = new Sample();
		long t0 = System.nanoTime();
		AddressIndexKeyIterator iterator;
		try {
			iterator = new AddressIndexKeyIterator(table, column, addrMap, addrSet, true);
		}
		catch (Exception e) {
			s.reason = e.toString();
			s.initMs = (System.nanoTime() - t0) / 1_000_000.0;
			return s;
		}
		long t1 = System.nanoTime();
		try {
			while (iterator.hasNext()) {
				iterator.next();
				s.rows++;
			}
		}
		catch (Exception e) {
			s.reason = e.toString();
		}
		long t2 = System.nanoTime();
		s.initMs = (t1 - t0) / 1_000_000.0;
		s.scanMs = (t2 - t1) / 1_000_000.0;
		return s;
	}

	private static double median(List<Double> values) {
		if (values.isEmpty()) {
			return Double.NaN;
		}
		List<Double> sorted = new ArrayList<>(values);
		sorted.sort(null);
		int n = sorted.size();
		return n % 2 == 1 ? sorted.get(n / 2)
				: (sorted.get(n / 2 - 1) + sorted.get(n / 2)) / 2.0;
	}

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		int rounds = args.length > 0 && !args[0].trim().isEmpty()
				? Integer.parseInt(args[0].trim())
				: 5;
		String only = args.length > 1 ? args[1].trim() : "";

		Object handleObject = currentProgram.getClass().getMethod("getDBHandle").invoke(currentProgram);
		DBHandle handle = (DBHandle) handleObject;
		AddressMap addrMap = ((ProgramDB) currentProgram).getAddressMap();
		AddressSetView addrSet = currentProgram.getMemory().getAllInitializedAddressSet();

		Map<String, Table> tables = new LinkedHashMap<>();
		for (Table table : handle.getTables()) {
			tables.put(table.getName(), table);
		}

		List<Double> offInit = new ArrayList<>();
		List<Double> offScan = new ArrayList<>();
		List<Double> onInit = new ArrayList<>();
		List<Double> onScan = new ArrayList<>();
		long offRows = 0;
		long onRows = 0;
		boolean rowsEqual = true;
		int columns = 0;

		long servedBefore = NativeIndexFieldIterator.servedRows();
		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
		long unsupportedBefore = NativeIndexFieldIterator.unsupportedIterators();

		for (Table table : tables.values()) {
			if (!only.isEmpty() && !table.getName().contains(only)) {
				continue;
			}
			for (int column : table.getIndexedColumns()) {
				Field field = table.getSchema().getFields()[column];
				// 与 `AddressIndexKeyIterator` 的可建集一致：变长拒绝、非 LongField 也拒绝。
				if (field.isVariableLength() || !(field instanceof LongField)) {
					continue;
				}
				columns++;
				String id = table.getName() + "#" + column;

				// 预热：每个模式各一次，不计入。
				measure(table, column, addrMap, addrSet, "OFF");
				measure(table, column, addrMap, addrSet, "ON");

				List<Double> myOffInit = new ArrayList<>();
				List<Double> myOffScan = new ArrayList<>();
				List<Double> myOnInit = new ArrayList<>();
				List<Double> myOnScan = new ArrayList<>();
				long myOffRows = -1;
				long myOnRows = -1;
				for (int round = 1; round <= rounds; round++) {
					// 交替顺序：偶轮 OFF→ON，奇轮 ON→OFF。
					String[] order = round % 2 == 0 ? new String[] { "ON", "OFF" }
							: new String[] { "OFF", "ON" };
					for (String mode : order) {
						Sample s = measure(table, column, addrMap, addrSet, mode);
						println("TIMING id=" + id + " mode=" + mode + " round=" + round +
							" initMs=" + String.format(java.util.Locale.ROOT, "%.3f", s.initMs) +
							" scanMs=" + String.format(java.util.Locale.ROOT, "%.3f", s.scanMs) +
							" rows=" + s.rows +
							(s.reason == null ? "" : " reason=" + s.reason.replace(' ', '_')));
						if ("OFF".equals(mode)) {
							if (myOffRows >= 0 && myOffRows != s.rows) {
								rowsEqual = false;
							}
							myOffRows = s.rows;
							myOffInit.add(s.initMs);
							myOffScan.add(s.scanMs);
						}
						else {
							if (myOnRows >= 0 && myOnRows != s.rows) {
								rowsEqual = false;
							}
							myOnRows = s.rows;
							myOnInit.add(s.initMs);
							myOnScan.add(s.scanMs);
						}
					}
				}
				if (myOffRows != myOnRows) {
					rowsEqual = false;
				}
				offInit.add(median(myOffInit));
				offScan.add(median(myOffScan));
				onInit.add(median(myOnInit));
				onScan.add(median(myOnScan));
				offRows += myOffRows;
				onRows += myOnRows;
				println("SUMMARY id=" + id +
					" mode=OFF initMedianMs=" + fmt(median(myOffInit)) +
					" scanMedianMs=" + fmt(median(myOffScan)) + " rows=" + myOffRows);
				println("SUMMARY id=" + id +
					" mode=ON initMedianMs=" + fmt(median(myOnInit)) +
					" scanMedianMs=" + fmt(median(myOnScan)) + " rows=" + myOnRows);
			}
		}

		StringBuilder total = new StringBuilder("TOTALS mode=");
		total.append("OFF columns=").append(columns)
			.append(" initMedianMs=").append(fmt(sum(offInit)))
			.append(" scanMedianMs=").append(fmt(sum(offScan)))
			.append(" rows=").append(offRows);
		println(total.toString());
		println("TOTALS mode=ON columns=" + columns +
			" initMedianMs=" + fmt(sum(onInit)) +
			" scanMedianMs=" + fmt(sum(onScan)) +
			" rows=" + onRows);
		println("VERDICT rowsEqual=" + rowsEqual +
			" columns=" + columns +
			" servedOn=" + (NativeIndexFieldIterator.servedRows() - servedBefore) +
			" fallbackOn=" + (NativeIndexFieldIterator.fallbackWarnings() - fallbackBefore) +
			" unsupportedOn=" + (NativeIndexFieldIterator.unsupportedIterators() - unsupportedBefore));
	}

	private static String fmt(double value) {
		return String.format(java.util.Locale.ROOT, "%.3f", value);
	}

	private static double sum(List<Double> values) {
		double total = 0;
		for (double value : values) {
			total += value;
		}
		return total;
	}
}

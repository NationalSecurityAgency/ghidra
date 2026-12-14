import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Paths;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
public class U0OracleGen {
  private static Class<?> cls(ClassLoader loader, String name) throws Exception {
    return Class.forName(name, true, loader);
  }
  public static void main(String[] args) throws Exception {
    URL[] urls = new URL[args.length - 1];
    for (int i = 1; i < args.length; i++) {
      urls[i - 1] = Paths.get(args[i]).toUri().toURL();
    }
    ClassLoader loader = new URLClassLoader(urls, U0OracleGen.class.getClassLoader());
    Class<?> schemaCls = cls(loader, "db.Schema");
    Class<?> fieldCls = cls(loader, "db.Field");
    Class<?> longFieldCls = cls(loader, "db.LongField");
    Class<?> intFieldCls = cls(loader, "db.IntField");
    Class<?> dbHandleCls = cls(loader, "db.DBHandle");
    Class<?> dbRecordCls = cls(loader, "db.DBRecord");
    Class<?> taskCls = cls(loader, "ghidra.util.task.TaskMonitor");
    Object longField = longFieldCls.getField("INSTANCE").get(null);
    Object intField = intFieldCls.getField("INSTANCE").get(null);
    Class<?> fieldArrayCls = java.lang.reflect.Array.newInstance(fieldCls, 0).getClass();
    Class<?> intArrayCls = int[].class;
    Object fieldArray = java.lang.reflect.Array.newInstance(fieldCls, 1);
    java.lang.reflect.Array.set(fieldArray, 0, intField);
    Object schema = schemaCls.getConstructor(int.class, String.class, fieldArrayCls,
        String[].class).newInstance(Integer.valueOf(0), "Key", fieldArray,
            new String[] { "value" });
    Object db = dbHandleCls.getConstructor(int.class, long.class).newInstance(1024, 4L * 1024 * 1024);
    try {
      Method getMaster = dbHandleCls.getDeclaredMethod("getMasterTable");
      getMaster.setAccessible(true);
      Object master = getMaster.invoke(db);
      Class<?> masterCls = cls(loader, "db.MasterTable");
      Method createTable = dbHandleCls.getDeclaredMethod("createTable", String.class, schemaCls);
      createTable.setAccessible(true);
      Method flush = masterCls.getDeclaredMethod("flush");
      flush.setAccessible(true);
      Method getRecord = schemaCls.getMethod("createRecord", long.class);
      Method setInt = dbRecordCls.getMethod("setIntValue", int.class, int.class);
      Method startTx = dbHandleCls.getDeclaredMethod("startTransaction");
      Method endTx = dbHandleCls.getDeclaredMethod("endTransaction", long.class, boolean.class);
      Method getTable = dbHandleCls.getMethod("getTable", String.class);
      Method putRecord = cls(loader, "db.Table").getMethod("putRecord", dbRecordCls);
      Method getMaxKey = cls(loader, "db.Table").getMethod("getMaxKey");
      Method getKey = cls(loader, "db.Table").getMethod("getKey");
      Method saveAs = dbHandleCls.getMethod("saveAs", File.class, boolean.class, taskCls);
      Object dummy = taskCls.getField("DUMMY").get(null);
      long tx = (Long) startTx.invoke(db);
      Object table;
      try { table = createTable.invoke(db, "U0Keys", schema); }
      finally { endTx.invoke(db, tx, true); }
      long[] keys = { 0, 1, 2, 7, 21, 9, 34, 34 };
      for (long key : keys) {
        Object rec = getRecord.invoke(schema, key);
        setInt.invoke(rec, 0, (int) key);
        long wtx = (Long) startTx.invoke(db);
        try { putRecord.invoke(table, rec); }
        finally { endTx.invoke(db, wtx, true); }
      }
      System.out.println("U0GEN maxKey=" + getMaxKey.invoke(table) + " nextKey=" + getKey.invoke(table));
      long flushTx = (Long) startTx.invoke(db);
      try { flush.invoke(master); }
      finally { endTx.invoke(db, flushTx, true); }
      saveAs.invoke(db, new File(args[0]), true, dummy);
    }
    finally { dbHandleCls.getMethod("close").invoke(db); }
  }
}

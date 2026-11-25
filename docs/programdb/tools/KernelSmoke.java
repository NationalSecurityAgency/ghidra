//Smoke test for the native kernel loader facade (S2/S3 gate).
//@category Internal
//@keybinding
//@menupath
//@toolbar

import ghidra.app.script.GhidraScript;

public class KernelSmoke extends GhidraScript {

    @Override
    public void run() throws Exception {
        System.setProperty("ghidra.native.kernel.enabled", "true");
        try {
            ClassLoader cl = Thread.currentThread().getContextClassLoader();
            Class<?> c;
            try {
                c = Class.forName("db.buffers.NativeKernelLoader", false, cl);
            } catch (ClassNotFoundException e) {
                c = Class.forName("db.buffers.NativeKernelLoader", false,
                    getClass().getClassLoader());
            }
            Object loader = c.getMethod("load").invoke(null);
            boolean avail = Boolean.TRUE.equals(c.getMethod("isAvailable").invoke(loader));
            int abi = ((Integer) c.getMethod("abi").invoke(loader)).intValue();
            int[] ping = (int[]) c.getMethod("ping", int.class).invoke(loader,
                Integer.valueOf(0x1234));
            println("KERNEL_AVAILABLE=" + avail);
            println("KERNEL_ABI=0x" + Integer.toHexString(abi));
            println("KERNEL_PING=" + ping[0] + "/0x" + Integer.toHexString(ping[1]).toUpperCase());
        } catch (ClassNotFoundException e) {
            println("KERNEL_CLASS_NOT_FOUND");
        } catch (Throwable t) {
            println("KERNEL_SMOKE_ERROR=" + t);
        }
    }
}

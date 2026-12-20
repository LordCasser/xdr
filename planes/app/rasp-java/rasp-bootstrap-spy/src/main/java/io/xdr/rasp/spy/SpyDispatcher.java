package io.xdr.rasp.spy;

/**
 * Zero-dependency, lock-free volatile spy bridge loaded into the JVM Bootstrap
 * ClassLoader via {@code Instrumentation.appendToBootstrapClassLoaderSearch}.
 *
 * <p>Instrumented JDK classes (e.g. {@code ProcessBuilder}, {@code Socket},
 * {@code ObjectInputStream}) invoke static methods on this class without
 * coupling to application or agent classloaders. Uses zero {@code synchronized}
 * blocks to remain Virtual-Thread (Project Loom) pinning-free.
 */
public final class SpyDispatcher {

    private static volatile SpyListener listener;

    private static final ThreadLocal<Boolean> IN_HOOK = new ThreadLocal<>();

    private SpyDispatcher() {}

    public static void register(SpyListener newListener) {
        listener = newListener;
    }

    public static void unregister() {
        listener = null;
    }

    public static SpyListener current() {
        return listener;
    }

    public static boolean isReentering() {
        return Boolean.TRUE.equals(IN_HOOK.get());
    }

    private static boolean enterHook() {
        if (Boolean.TRUE.equals(IN_HOOK.get())) {
            return false;
        }
        IN_HOOK.set(Boolean.TRUE);
        return true;
    }

    private static void exitHook() {
        IN_HOOK.remove();
    }

    public static void onSqlExecute(String jdbcUrl, String sql, boolean parameterized) {
        SpyListener active = listener;
        if (active == null || !enterHook()) {
            return;
        }
        try {
            active.onSqlExecute(jdbcUrl, sql, parameterized);
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable ignored) {
            // Fail-open on unexpected internal RASP runtime faults.
        } finally {
            exitHook();
        }
    }

    public static void onProcessStart(String program, String[] args, boolean viaShell) {
        SpyListener active = listener;
        if (active == null || !enterHook()) {
            return;
        }
        try {
            active.onProcessStart(program, args, viaShell);
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable ignored) {
            // Fail-open.
        } finally {
            exitHook();
        }
    }

    public static void onFileOpen(String path, boolean write, String archiveRoot) {
        SpyListener active = listener;
        if (active == null || !enterHook()) {
            return;
        }
        try {
            active.onFileOpen(path, write, archiveRoot);
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable ignored) {
            // Fail-open.
        } finally {
            exitHook();
        }
    }

    public static void onSocketConnect(String hostOrUrl, String[] resolvedIps, int port) {
        SpyListener active = listener;
        if (active == null || !enterHook()) {
            return;
        }
        try {
            active.onSocketConnect(hostOrUrl, resolvedIps, port);
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable ignored) {
            // Fail-open.
        } finally {
            exitHook();
        }
    }

    public static void onDeserResolveClass(String className, Class<?> resolvedClass) {
        SpyListener active = listener;
        if (active == null || !enterHook()) {
            return;
        }
        try {
            active.onDeserResolveClass(className, resolvedClass);
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable ignored) {
            // Fail-open.
        } finally {
            exitHook();
        }
    }

    public static void onJndiLookup(String name, String factoryClassName, String beanClassName) {
        SpyListener active = listener;
        if (active == null || !enterHook()) {
            return;
        }
        try {
            active.onJndiLookup(name, factoryClassName, beanClassName);
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable ignored) {
            // Fail-open.
        } finally {
            exitHook();
        }
    }

    public static void onReflectionOrExec(String targetClass, String memberName) {
        SpyListener active = listener;
        if (active == null || !enterHook()) {
            return;
        }
        try {
            active.onReflectionOrExec(targetClass, memberName);
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable ignored) {
            // Fail-open.
        } finally {
            exitHook();
        }
    }

    public static void onDynamicWebComponentRegister(
            String componentKind, String componentName, String urlPattern) {
        SpyListener active = listener;
        if (active == null || !enterHook()) {
            return;
        }
        try {
            active.onDynamicWebComponentRegister(componentKind, componentName, urlPattern);
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable ignored) {
            // Fail-open.
        } finally {
            exitHook();
        }
    }

    public static void onMethodEntry(
            String ownerInternalName, String methodName, String descriptor, Object[] args) {
        SpyListener active = listener;
        if (active == null || !enterHook()) {
            return;
        }
        try {
            active.onMethodEntry(ownerInternalName, methodName, descriptor, args);
        } catch (SecurityException se) {
            throw se;
        } catch (Throwable ignored) {
            // Fail-open.
        } finally {
            exitHook();
        }
    }
}

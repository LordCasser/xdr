package io.xdr.rasp.bridge;

import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Exact JNI native binding matching {@code crates/xdr-appsec-ffi/src/abi.rs}
 * ({@code Java_io_xdr_rasp_bridge_NativeBridge_*}).
 *
 * <p>Library loading uses {@link ReentrantLock} rather than {@code synchronized}
 * to avoid pinning carrier threads on JDK 21+/23 Virtual Threads.
 */
public final class NativeBridge {

    private static final AtomicBoolean LOADED = new AtomicBoolean(false);
    private static final AtomicReference<String> LOADED_PATH = new AtomicReference<>();
    private static final ReentrantLock LOAD_LOCK = new ReentrantLock();

    private NativeBridge() {}

    public static native int abiVersion();

    public static native long init(byte[] cfgJsonUtf8);

    public static native int applyPolicyDsse(long handle, byte[] dsseUtf8, byte[] trustUtf8);

    public static native int setWorkloadIsolation(long handle, boolean isolated);

    public static native byte[] evalTlv(long handle, byte[] frameBytes);

    public static native byte[] stageClassDump(long handle, byte[] labelUtf8, byte[] data);

    public static native byte[] popEventsJsonl(long handle, int maxEvents);

    public static native byte[] healthJson(long handle);

    public static native void shutdown(long handle);

    /** Returns the resolved absolute path (or library name) once loaded. */
    public static String loadedLibraryPath() {
        return LOADED_PATH.get();
    }

    /** Ensures {@code xdr_appsec_ffi} native JNI library is loaded exactly once. */
    public static void ensureLoaded() {
        if (LOADED.get()) {
            return;
        }
        LOAD_LOCK.lock();
        try {
            if (LOADED.get()) {
                return;
            }
            Path explicit = resolveExplicitPath();
            if (explicit != null) {
                loadAbsolute(explicit);
                return;
            }

            Path discovered = discoverWorkspaceLibrary();
            if (discovered != null) {
                loadAbsolute(discovered);
                return;
            }

            System.loadLibrary("xdr_appsec_ffi");
            LOADED_PATH.set("java.library.path:xdr_appsec_ffi");
            LOADED.set(true);
        } finally {
            LOAD_LOCK.unlock();
        }
    }

    private static void loadAbsolute(Path path) {
        String abs = path.toAbsolutePath().normalize().toString();
        System.load(abs);
        LOADED_PATH.set(abs);
        LOADED.set(true);
    }

    private static Path resolveExplicitPath() {
        String prop = System.getProperty("xdr.rasp.lib");
        if (prop != null && !prop.isBlank()) {
            Path p = Path.of(prop.trim());
            if (Files.isRegularFile(p)) {
                return p;
            }
            throw new UnsatisfiedLinkError("xdr.rasp.lib does not point to a file: " + p);
        }
        String env = System.getenv("XDR_RASP_LIB_PATH");
        if (env != null && !env.isBlank()) {
            Path p = Path.of(env.trim());
            if (Files.isRegularFile(p)) {
                return p;
            }
            throw new UnsatisfiedLinkError("XDR_RASP_LIB_PATH does not point to a file: " + p);
        }
        return null;
    }

    private static Path discoverWorkspaceLibrary() {
        String libFile = platformLibraryFileName();
        Path fromCwd = walkUpForLibrary(Path.of("").toAbsolutePath().normalize(), libFile);
        if (fromCwd != null) {
            return fromCwd;
        }
        try {
            URL loc = NativeBridge.class.getProtectionDomain().getCodeSource().getLocation();
            if (loc != null) {
                Path codePath = Path.of(loc.toURI()).toAbsolutePath().normalize();
                return walkUpForLibrary(codePath, libFile);
            }
        } catch (URISyntaxException | SecurityException | IllegalArgumentException ignored) {
            // Fall through to System.loadLibrary.
        }
        return null;
    }

    private static Path walkUpForLibrary(Path start, String libFile) {
        Path cursor = Files.isDirectory(start) ? start : start.getParent();
        for (int depth = 0; depth < 10 && cursor != null; depth++) {
            Path release = cursor.resolve("target").resolve("release").resolve(libFile);
            if (Files.isRegularFile(release)) {
                return release;
            }
            Path debug = cursor.resolve("target").resolve("debug").resolve(libFile);
            if (Files.isRegularFile(debug)) {
                return debug;
            }
            cursor = cursor.getParent();
        }
        return null;
    }

    private static String platformLibraryFileName() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("mac") || os.contains("darwin")) {
            return "libxdr_appsec_ffi.dylib";
        }
        if (os.contains("win")) {
            return "xdr_appsec_ffi.dll";
        }
        return "libxdr_appsec_ffi.so";
    }
}

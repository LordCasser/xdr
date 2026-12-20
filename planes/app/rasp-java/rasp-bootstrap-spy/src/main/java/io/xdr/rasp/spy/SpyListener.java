package io.xdr.rasp.spy;

/**
 * Callback interface implemented by {@code rasp-agent} and registered into
 * {@link SpyDispatcher} residing in the JVM Bootstrap ClassLoader.
 *
 * <p>Implementations throw {@link SecurityException} (specifically
 * {@code RaspSecurityException}) to block a malicious operation; all other
 * internal exceptions are caught and fail-open inside {@link SpyDispatcher}.
 */
public interface SpyListener {

    default void onSqlExecute(String jdbcUrl, String sql, boolean parameterized) {}

    default void onProcessStart(String program, String[] args, boolean viaShell) {}

    default void onFileOpen(String path, boolean write, String archiveRoot) {}

    default void onSocketConnect(String hostOrUrl, String[] resolvedIps, int port) {}

    default void onDeserResolveClass(String className, Class<?> resolvedClass) {}

    default void onJndiLookup(String name, String factoryClassName, String beanClassName) {}

    default void onReflectionOrExec(String targetClass, String memberName) {}

    default void onDynamicWebComponentRegister(
            String componentKind, String componentName, String urlPattern) {}

    default void onMethodEntry(
            String ownerInternalName, String methodName, String descriptor, Object[] args) {}
}

package io.xdr.rasp.agent;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.detectors.DeserializationDetector;
import io.xdr.rasp.detectors.ExpressionDetector;
import io.xdr.rasp.detectors.JndiDetector;
import io.xdr.rasp.detectors.MemshellTransformer;
import io.xdr.rasp.detectors.RuntimeRegistrationGuard;
import io.xdr.rasp.sinks.CommandInterceptor;
import io.xdr.rasp.sinks.FileInterceptor;
import io.xdr.rasp.sinks.SqlInterceptor;
import io.xdr.rasp.sinks.SsrfSocketInterceptor;
import io.xdr.rasp.spy.SpyDispatcher;
import io.xdr.rasp.spy.SpyListener;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.lang.instrument.Instrumentation;
import java.lang.instrument.UnmodifiableClassException;
import java.lang.reflect.Method;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.jar.JarFile;
import javax.naming.InitialContext;

/**
 * JVM {@code -javaagent} entrypoint supporting both static startup ({@link #premain}) and
 * dynamic Attach API loading ({@link #agentmain}).
 *
 * <p>Appends {@code rasp-bootstrap-spy.jar} to the JVM Bootstrap ClassLoader search path,
 * initializes the native {@link RaspRuntimeClient}, binds the lock-free {@link SpyDispatcher},
 * and installs {@link MemshellTransformer} with default JDK/container ASM hook profiles enabled.
 */
public final class RaspPremain {

    private static final AtomicBoolean INITIALIZED = new AtomicBoolean(false);
    private static final AtomicReference<RaspRuntimeClient> ACTIVE_CLIENT = new AtomicReference<>();
    private static final AtomicReference<MemshellTransformer> ACTIVE_TRANSFORMER =
            new AtomicReference<>();

    private RaspPremain() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        initialize(agentArgs, inst);
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        initialize(agentArgs, inst);
    }

    public static boolean isInitialized() {
        return INITIALIZED.get();
    }

    public static RaspRuntimeClient activeClient() {
        return ACTIVE_CLIENT.get();
    }

    public static MemshellTransformer activeTransformer() {
        return ACTIVE_TRANSFORMER.get();
    }

    /**
     * Builds the production {@link SpyListener} dispatching both typed spy callbacks and generic
     * ASM-woven {@link SpyListener#onMethodEntry} hooks to the RASP interceptors and guards.
     */
    public static SpyListener createSpyListener(RaspRuntimeClient client) {
        Objects.requireNonNull(client, "client");
        SqlInterceptor sql = new SqlInterceptor(client);
        CommandInterceptor cmd = new CommandInterceptor(client);
        FileInterceptor file = new FileInterceptor(client);
        SsrfSocketInterceptor ssrf = new SsrfSocketInterceptor(client);
        DeserializationDetector deser = new DeserializationDetector(client);
        JndiDetector jndi = new JndiDetector(client);
        ExpressionDetector expr = new ExpressionDetector(client);
        RuntimeRegistrationGuard regGuard = new RuntimeRegistrationGuard(client);
        return new AgentSpyListener(sql, cmd, file, ssrf, deser, jndi, expr, regGuard);
    }

    private static void initialize(String agentArgs, Instrumentation inst) {
        if (!INITIALIZED.compareAndSet(false, true)) {
            return;
        }
        try {
            Map<String, String> parsedArgs = parseAgentArgs(agentArgs);
            if (inst != null) {
                appendBootstrapSpyJar(inst, parsedArgs.get("spyJar"));
            }

            String cfgJson = resolveConfigJson(parsedArgs);
            RaspRuntimeClient client = RaspRuntimeClient.create(cfgJson);
            ACTIVE_CLIENT.set(client);

            SpyDispatcher.register(createSpyListener(client));

            Set<String> customPrefixes = parseInstrumentPrefixes(parsedArgs.get("instrumentPrefixes"));
            MemshellTransformer transformer =
                    new MemshellTransformer(
                            client, customPrefixes, MemshellTransformer.DEFAULT_HOOK_PROFILES);
            ACTIVE_TRANSFORMER.set(transformer);
            if (inst != null) {
                boolean canRetransform = inst.isRetransformClassesSupported();
                inst.addTransformer(transformer, canRetransform);
                if (canRetransform) {
                    retransformLoadedHookTargets(inst, transformer);
                }
            }

            Runtime.getRuntime()
                    .addShutdownHook(
                            new Thread(
                                    () -> {
                                        SpyDispatcher.unregister();
                                        RaspRuntimeClient active = ACTIVE_CLIENT.getAndSet(null);
                                        if (active != null) {
                                            active.close();
                                        }
                                    },
                                    "xdr-rasp-shutdown"));
        } catch (Throwable t) {
            INITIALIZED.set(false);
            throw t;
        }
    }

    private static void retransformLoadedHookTargets(
            Instrumentation inst, MemshellTransformer transformer) {
        List<Class<?>> targets = new ArrayList<>();
        for (Class<?> loaded : inst.getAllLoadedClasses()) {
            if (transformer.matchesHookProfile(loaded) && inst.isModifiableClass(loaded)) {
                targets.add(loaded);
            }
        }
        if (targets.isEmpty()) {
            return;
        }
        for (Class<?> target : targets) {
            try {
                inst.retransformClasses(target);
            } catch (UnmodifiableClassException | UnsupportedOperationException ignored) {
                // Continue retransforming remaining hook targets.
            }
        }
    }

    private static Set<String> parseInstrumentPrefixes(String rawPrefixes) {
        if (rawPrefixes == null || rawPrefixes.isBlank()) {
            return Collections.emptySet();
        }
        Set<String> prefixes = new LinkedHashSet<>();
        for (String item : rawPrefixes.split("[;:]")) {
            String trimmed = item.trim().replace('.', '/');
            if (!trimmed.isEmpty()) {
                prefixes.add(trimmed);
            }
        }
        return prefixes;
    }

    private static void appendBootstrapSpyJar(Instrumentation inst, String explicitSpyJar) {
        Path spyPath = locateBootstrapSpyJar(explicitSpyJar);
        if (spyPath == null || !Files.isRegularFile(spyPath)) {
            return;
        }
        try {
            inst.appendToBootstrapClassLoaderSearch(new JarFile(spyPath.toFile()));
        } catch (IOException ignored) {
            // Spy may already be visible on the classpath during embedded test runs.
        }
    }

    private static Path locateBootstrapSpyJar(String explicitSpyJar) {
        if (explicitSpyJar != null && !explicitSpyJar.isBlank()) {
            return Path.of(explicitSpyJar.trim());
        }
        String prop = System.getProperty("xdr.rasp.spy.jar");
        if (prop != null && !prop.isBlank()) {
            return Path.of(prop.trim());
        }
        try {
            URL loc = SpyDispatcher.class.getProtectionDomain().getCodeSource().getLocation();
            if (loc != null) {
                Path candidate = Path.of(loc.toURI());
                if (Files.isRegularFile(candidate) && candidate.toString().endsWith(".jar")) {
                    return candidate;
                }
            }
        } catch (URISyntaxException | SecurityException | IllegalArgumentException ignored) {
            // Ignore when running from unpacked target/classes.
        }
        return null;
    }

    private static String resolveConfigJson(Map<String, String> parsedArgs) {
        return resolveConfigJson(parsedArgs, System.getenv());
    }

    /**
     * Resolves the JSON configuration for {@link RaspRuntimeClient#create(String)} from explicit
     * {@code config} agent args, {@code XDR_RASP_CONFIG_JSON}, or environment-driven defaults
     * ({@code XDR_SERVICE_NAME}, {@code XDR_TRUSTED_PROXIES}, {@code XDR_GROUP}).
     */
    public static String resolveConfigJson(
            Map<String, String> parsedArgs, Map<String, String> env) {
        String fromArg = parsedArgs == null ? null : parsedArgs.get("config");
        if (fromArg != null && !fromArg.isBlank()) {
            return fromArg;
        }
        String fromEnv = env == null ? null : env.get("XDR_RASP_CONFIG_JSON");
        if (fromEnv != null && !fromEnv.isBlank()) {
            return fromEnv;
        }
        String rawService = env == null ? null : env.get("XDR_SERVICE_NAME");
        String serviceName =
                (rawService == null || rawService.isBlank())
                        ? "xdr-rasp-java"
                        : rawService.trim();
        String trustedProxies = env == null ? null : env.get("XDR_TRUSTED_PROXIES");
        String group = env == null ? null : env.get("XDR_GROUP");

        StringBuilder sb = new StringBuilder(128);
        sb.append("{\"runtime_kind\":\"jvm\",\"service_name\":");
        appendJsonString(sb, serviceName);
        if (trustedProxies != null && !trustedProxies.isEmpty()) {
            sb.append(",\"trusted_proxies\":");
            appendJsonString(sb, trustedProxies);
        }
        if (group != null && !group.isEmpty()) {
            sb.append(",\"labels\":{\"group\":");
            appendJsonString(sb, group);
            sb.append('}');
        }
        sb.append('}');
        return sb.toString();
    }

    private static void appendJsonString(StringBuilder sb, String value) {
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    static Map<String, String> parseAgentArgs(String agentArgs) {
        if (agentArgs == null || agentArgs.isBlank()) {
            return Collections.emptyMap();
        }
        Map<String, String> out = new HashMap<>();
        for (String pair : agentArgs.split(",")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && eq < pair.length() - 1) {
                out.put(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
            }
        }
        return out;
    }

    private static final class AgentSpyListener implements SpyListener {
        private final SqlInterceptor sql;
        private final CommandInterceptor cmd;
        private final FileInterceptor file;
        private final SsrfSocketInterceptor ssrf;
        private final DeserializationDetector deser;
        private final JndiDetector jndi;
        private final ExpressionDetector expr;
        private final RuntimeRegistrationGuard regGuard;

        private AgentSpyListener(
                SqlInterceptor sql,
                CommandInterceptor cmd,
                FileInterceptor file,
                SsrfSocketInterceptor ssrf,
                DeserializationDetector deser,
                JndiDetector jndi,
                ExpressionDetector expr,
                RuntimeRegistrationGuard regGuard) {
            this.sql = sql;
            this.cmd = cmd;
            this.file = file;
            this.ssrf = ssrf;
            this.deser = deser;
            this.jndi = jndi;
            this.expr = expr;
            this.regGuard = regGuard;
        }

        @Override
        public void onSqlExecute(String jdbcUrl, String query, boolean parameterized) {
            sql.checkSql(jdbcUrl, query, parameterized);
        }

        @Override
        public void onProcessStart(String program, String[] args, boolean viaShell) {
            expr.checkProcessExecution(program);
            List<String> argList =
                    args == null ? Collections.emptyList() : Arrays.asList(args);
            cmd.checkProcess(program, argList, viaShell);
        }

        @Override
        public void onFileOpen(String path, boolean write, String archiveRoot) {
            file.checkFileAccess(path, write, archiveRoot);
        }

        @Override
        public void onSocketConnect(String hostOrUrl, String[] resolvedIps, int port) {
            List<String> ips =
                    resolvedIps == null ? Collections.emptyList() : Arrays.asList(resolvedIps);
            ssrf.checkResolvedConnect(hostOrUrl, ips, port);
        }

        @Override
        public void onDeserResolveClass(String className, Class<?> resolvedClass) {
            deser.checkResolveClass(className, resolvedClass);
        }

        @Override
        public void onJndiLookup(String name, String factoryClassName, String beanClassName) {
            jndi.checkLookup(name, factoryClassName, beanClassName, Collections.emptyMap());
        }

        @Override
        public void onReflectionOrExec(String targetClass, String memberName) {
            expr.checkReflectionInvoke(targetClass, memberName);
        }

        @Override
        public void onDynamicWebComponentRegister(
                String componentKind, String componentName, String urlPattern) {
            regGuard.checkRegistration(componentKind, componentName, urlPattern);
        }

        @Override
        public void onMethodEntry(
                String ownerInternalName, String methodName, String descriptor, Object[] args) {
            if (ownerInternalName == null || methodName == null) {
                return;
            }
            Object self = (args != null && args.length >= 1) ? args[0] : null;

            // 1. java/lang/ProcessBuilder#start
            if ("start".equals(methodName)
                    && ("java/lang/ProcessBuilder".equals(ownerInternalName)
                            || self instanceof ProcessBuilder)) {
                if (self instanceof ProcessBuilder pb) {
                    List<String> command = pb.command();
                    if (command != null && !command.isEmpty()) {
                        expr.checkProcessExecution(command.get(0));
                        cmd.checkProcessBuilder(pb);
                    }
                }
                return;
            }

            // 2. java/io/ObjectInputStream#resolveClass
            if ("resolveClass".equals(methodName)
                    && ("java/io/ObjectInputStream".equals(ownerInternalName)
                            || self instanceof ObjectInputStream)) {
                if (args != null && args.length >= 2 && args[1] != null) {
                    if (args[1] instanceof ObjectStreamClass osc) {
                        Class<?> resolved = osc.forClass();
                        if (resolved == null) {
                            resolved = resolveClassWithoutInit(osc.getName(), self);
                        }
                        deser.checkResolveClass(osc.getName(), resolved);
                    } else if (args[1] instanceof String className) {
                        deser.checkResolveClass(className, resolveClassWithoutInit(className, self));
                    }
                }
                return;
            }

            // 2b. java/io/ObjectInputStream#resolveProxyClass
            if ("resolveProxyClass".equals(methodName)
                    && ("java/io/ObjectInputStream".equals(ownerInternalName)
                            || self instanceof ObjectInputStream)) {
                if (args != null && args.length >= 2 && args[1] instanceof String[] interfaces) {
                    deser.checkResolveProxyClass(interfaces);
                }
                return;
            }

            // 3. javax/naming/InitialContext#lookup
            if ("lookup".equals(methodName)
                    && ("javax/naming/InitialContext".equals(ownerInternalName)
                            || self instanceof InitialContext)) {
                if (args != null && args.length >= 2 && args[1] != null) {
                    jndi.checkLookup(args[1].toString());
                }
                return;
            }

            // 4. jakarta/servlet/ServletContext & javax/servlet/ServletContext #addFilter / #addServlet
            if (("addFilter".equals(methodName) || "addServlet".equals(methodName))
                    && ("jakarta/servlet/ServletContext".equals(ownerInternalName)
                            || "javax/servlet/ServletContext".equals(ownerInternalName)
                            || hasTypeInHierarchy(
                                    self,
                                    "jakarta.servlet.ServletContext",
                                    "javax.servlet.ServletContext"))) {
                String componentName =
                        (args != null && args.length >= 2 && args[1] != null)
                                ? String.valueOf(args[1])
                                : "unknown";
                String className = extractComponentClassName(args, 2);
                if ("addFilter".equals(methodName)) {
                    regGuard.checkAddFilter(componentName, className, "*");
                } else {
                    regGuard.checkAddServlet(componentName, className, "*");
                }
                return;
            }

            // 5. org/springframework/web/servlet/handler/AbstractHandlerMethodMapping#registerMapping
            if ("registerMapping".equals(methodName)
                    && ("org/springframework/web/servlet/handler/AbstractHandlerMethodMapping"
                                    .equals(ownerInternalName)
                            || hasTypeInHierarchy(
                                    self,
                                    "org.springframework.web.servlet.handler.AbstractHandlerMethodMapping"))) {
                String mappingInfo =
                        (args != null && args.length >= 2 && args[1] != null)
                                ? String.valueOf(args[1])
                                : "*";
                String handlerName = extractSpringHandlerName(args);
                regGuard.checkSpringRegisterMapping(mappingInfo, handlerName);
            }
        }

        private static Class<?> resolveClassWithoutInit(String className, Object self) {
            if (className == null || className.isBlank()) {
                return null;
            }
            ClassLoader tccl = Thread.currentThread().getContextClassLoader();
            Class<?> resolved = tryLoadClassWithoutInit(className, tccl);
            if (resolved != null) {
                return resolved;
            }
            ClassLoader selfLoader = self != null ? self.getClass().getClassLoader() : null;
            if (selfLoader != tccl) {
                resolved = tryLoadClassWithoutInit(className, selfLoader);
                if (resolved != null) {
                    return resolved;
                }
            }
            ClassLoader sysLoader = null;
            try {
                sysLoader = ClassLoader.getSystemClassLoader();
            } catch (SecurityException ignored) {
                // Ignore restricted SecurityManager environments.
            }
            if (sysLoader != tccl && sysLoader != selfLoader) {
                return tryLoadClassWithoutInit(className, sysLoader);
            }
            return null;
        }

        private static Class<?> tryLoadClassWithoutInit(String className, ClassLoader loader) {
            try {
                return Class.forName(className, false, loader);
            } catch (ClassNotFoundException | LinkageError | SecurityException ignored) {
                return null;
            }
        }

        private static boolean hasTypeInHierarchy(Object target, String... typeNames) {
            if (target == null) {
                return false;
            }
            Class<?> clazz = target.getClass();
            String directName = clazz.getName();
            for (String candidate : typeNames) {
                if (directName.equals(candidate)) {
                    return true;
                }
            }
            List<String> hierarchy = DeserializationDetector.collectHierarchy(clazz);
            for (String candidate : typeNames) {
                if (hierarchy.contains(candidate)) {
                    return true;
                }
            }
            return false;
        }

        private static String extractComponentClassName(Object[] args, int idx) {
            if (args == null || args.length <= idx || args[idx] == null) {
                return "unknown";
            }
            Object value = args[idx];
            if (value instanceof String s) {
                return s;
            }
            if (value instanceof Class<?> c) {
                return c.getName();
            }
            return value.getClass().getName();
        }

        private static String extractSpringHandlerName(Object[] args) {
            String handler = extractComponentClassName(args, 2);
            if (args != null && args.length >= 4 && args[3] != null) {
                if (args[3] instanceof Method m) {
                    return handler + "#" + m.getName();
                }
                return handler + "#" + args[3];
            }
            return handler;
        }
    }
}

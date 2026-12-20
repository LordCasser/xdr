package io.xdr.rasp.detectors;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import javax.naming.RefAddr;
import javax.naming.Reference;

/**
 * JNDI injection detector covering both remote URI schemes ({@code ldap://}, {@code ldaps://},
 * {@code rmi://}, {@code iiop://}, {@code corba://}, {@code corbaname:}, {@code iiopname:},
 * {@code dns://}) and local-classpath {@code ObjectFactory} bypass chains (e.g., Tomcat
 * {@code org.apache.naming.factory.BeanFactory}, {@code MemoryUserDatabaseFactory},
 * {@code MailSessionFactory}, {@code SendMailFactory}, {@code JdbcDataSourceFactory}, and
 * {@code MethodInvokingFactoryBean} combined with {@code ELProcessor}/{@code GroovyShell}/
 * {@code forceString}).
 */
public final class JndiDetector {

    private static final StackWalker STACK_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private static final List<String> DANGEROUS_JNDI_SCHEME_PREFIXES =
            List.of(
                    "ldap:",
                    "ldaps:",
                    "rmi:",
                    "iiop:",
                    "iiopname:",
                    "corba:",
                    "corbaname:",
                    "corbaloc:",
                    "dns:",
                    "nds:");

    private static final Set<String> DANGEROUS_LOCAL_FACTORIES =
            Set.of(
                    "org.apache.naming.factory.BeanFactory",
                    "org.apache.naming.factory.ResourceFactory",
                    "org.apache.naming.factory.MailSessionFactory",
                    "org.apache.naming.factory.SendMailFactory",
                    "org.apache.catalina.users.MemoryUserDatabaseFactory",
                    "org.apache.tomcat.dbcp.dbcp2.BasicDataSourceFactory",
                    "org.apache.commons.dbcp.BasicDataSourceFactory",
                    "org.apache.commons.dbcp2.BasicDataSourceFactory",
                    "com.zaxxer.hikari.HikariJNDIFactory",
                    "org.h2.jdbcx.JdbcDataSourceFactory",
                    "org.h2.util.JdbcUtils");

    private static final Set<String> STANDALONE_DANGEROUS_FACTORIES =
            Set.of(
                    "org.apache.naming.factory.BeanFactory",
                    "org.apache.naming.factory.MailSessionFactory",
                    "org.apache.naming.factory.SendMailFactory",
                    "org.apache.catalina.users.MemoryUserDatabaseFactory",
                    "org.h2.jdbcx.JdbcDataSourceFactory",
                    "org.h2.util.JdbcUtils");

    private static final Set<String> DANGEROUS_LOCAL_BEANS =
            Set.of(
                    "javax.el.ELProcessor",
                    "jakarta.el.ELProcessor",
                    "groovy.lang.GroovyShell",
                    "groovy.lang.GroovyClassLoader",
                    "javax.script.ScriptEngineManager",
                    "org.yaml.snakeyaml.Yaml",
                    "org.mvel2.sh.ShellSession",
                    "org.springframework.context.support.ClassPathXmlApplicationContext",
                    "org.springframework.context.support.FileSystemXmlApplicationContext",
                    "org.springframework.beans.factory.config.MethodInvokingFactoryBean",
                    "com.sun.glass.utils.NativeLibLoader");

    private final RaspRuntimeClient client;

    public JndiDetector(RaspRuntimeClient client) {
        this.client = Objects.requireNonNull(client, "client");
    }

    /** Checks a JNDI {@code InitialContext.lookup(String)} target URI/name. */
    public Verdict checkLookup(String name) {
        if (name == null || name.isBlank()) {
            return Verdict.allow();
        }
        String trimmed = name.trim();
        Verdict verdict =
                client.evaluateDeserTarget(
                        ContextHolder.current(), "", Collections.emptyList(), trimmed);
        client.enforceVerdict(verdict, "JNDI lookup (" + trimmed + ")", null);

        String matchedScheme = findDangerousJndiScheme(trimmed);
        if (matchedScheme != null) {
            return reportDangerousScheme(trimmed, matchedScheme);
        }
        return verdict;
    }

    /** Checks a JNDI {@link Reference} resolved by {@code NamingManager.getObjectInstance}. */
    public Verdict checkReference(String lookupName, Reference ref) {
        if (ref == null) {
            return checkLookup(lookupName);
        }
        Map<String, String> attrs = new LinkedHashMap<>();
        Enumeration<RefAddr> all = ref.getAll();
        while (all != null && all.hasMoreElements()) {
            RefAddr addr = all.nextElement();
            if (addr != null && addr.getType() != null) {
                Object content = addr.getContent();
                attrs.put(addr.getType(), content == null ? "" : String.valueOf(content));
            }
        }
        return checkLookup(lookupName, ref.getFactoryClassName(), ref.getClassName(), attrs);
    }

    /**
     * Checks a JNDI lookup paired with local {@code ObjectFactory} / target bean metadata,
     * catching remote schemes (including {@code corbaname:}/{@code iiopname:} without {@code //})
     * and local Tomcat/H2/Spring {@code ObjectFactory} bypass chains.
     */
    public Verdict checkLookup(
            String lookupName,
            String factoryClassName,
            String beanClassName,
            Map<String, String> refAttributes) {
        String trimmedName = lookupName == null ? "" : lookupName.trim();
        String factory = factoryClassName == null ? "" : factoryClassName.trim();
        String bean = beanClassName == null ? "" : beanClassName.trim();

        List<String> hierarchy = new ArrayList<>(2);
        if (!factory.isEmpty()) {
            hierarchy.add(factory);
        }
        if (!bean.isEmpty() && !bean.equals(factory)) {
            hierarchy.add(bean);
        }

        // Path A: Rust DeserTarget handles remote JNDI schemes & known gadget factories/beans.
        Verdict pathA =
                client.evaluateDeserTarget(
                        ContextHolder.current(), bean, hierarchy, trimmedName);
        client.enforceVerdict(
                pathA,
                "JNDI lookup/factory (" + trimmedName + ", factory=" + factory + ", bean=" + bean + ")",
                null);

        // Path B1: Catch schemes without `//` (e.g. `corbaname:iiop:...`, `iiopname:...`).
        String matchedScheme = findDangerousJndiScheme(trimmedName);
        if (matchedScheme != null) {
            return reportDangerousScheme(trimmedName, matchedScheme);
        }

        // Path B2: Local ObjectFactory / FactoryBean bypass check.
        boolean dangerousFactory = isDangerousFactory(factory);
        boolean standaloneFactory = isStandaloneDangerousFactory(factory);
        boolean dangerousBean = isDangerousBean(bean) || isDangerousBean(factory);
        boolean hasForceString = hasForceStringAttr(refAttributes);
        boolean activeRequest = ContextHolder.isActive();

        if (dangerousBean
                || standaloneFactory
                || (dangerousFactory && (hasForceString || activeRequest))) {
            String summary =
                    "Local JNDI ObjectFactory bypass blocked: factory="
                            + factory
                            + ", bean="
                            + bean
                            + (hasForceString ? " (forceString present)" : "");
            Verdict pathB =
                    client.reportVmDetection(
                            ContextHolder.current(),
                            "jvm.jndi.local_factory",
                            "jndi_injection",
                            true,
                            summary,
                            factory + " -> " + bean,
                            captureStackFrames(16),
                            "");
            client.enforceVerdict(pathB, summary, null);
            return pathB;
        }

        return pathA;
    }

    private Verdict reportDangerousScheme(String lookupName, String matchedScheme) {
        String summary = "Dangerous JNDI URI scheme blocked (" + matchedScheme + "): " + lookupName;
        Verdict pathB =
                client.reportVmDetection(
                        ContextHolder.current(),
                        "jvm.jndi.dangerous_scheme",
                        "jndi_injection",
                        true,
                        summary,
                        lookupName,
                        captureStackFrames(16),
                        "");
        client.enforceVerdict(pathB, summary, null);
        return pathB;
    }

    /**
     * Matches remote JNDI URI schemes including schemeless-authority forms such as
     * {@code corbaname:iiop:host:port#obj} and {@code iiopname:host:port/obj} without {@code //}.
     */
    static String findDangerousJndiScheme(String lookupName) {
        if (lookupName == null || lookupName.isBlank()) {
            return null;
        }
        String lower = lookupName.trim().toLowerCase(Locale.ROOT);
        if (lower.startsWith("jndi:")) {
            lower = lower.substring(5).trim();
        }
        for (String prefix : DANGEROUS_JNDI_SCHEME_PREFIXES) {
            if (lower.startsWith(prefix)) {
                return prefix;
            }
        }
        return null;
    }

    private static boolean isDangerousFactory(String factory) {
        if (factory.isEmpty()) {
            return false;
        }
        return DANGEROUS_LOCAL_FACTORIES.contains(factory)
                || factory.endsWith(".BeanFactory")
                || factory.contains("BasicDataSourceFactory");
    }

    private static boolean isStandaloneDangerousFactory(String factory) {
        if (factory.isEmpty()) {
            return false;
        }
        return STANDALONE_DANGEROUS_FACTORIES.contains(factory)
                || factory.endsWith(".BeanFactory");
    }

    private static boolean isDangerousBean(String bean) {
        if (bean.isEmpty()) {
            return false;
        }
        if (DANGEROUS_LOCAL_BEANS.contains(bean)) {
            return true;
        }
        String lower = bean.toLowerCase(Locale.ROOT);
        return lower.contains("elprocessor")
                || lower.contains("groovyshell")
                || lower.contains("groovyclassloader")
                || lower.contains("scriptenginemanager")
                || lower.contains("methodinvokingfactorybean");
    }

    private static boolean hasForceStringAttr(Map<String, String> attrs) {
        if (attrs == null || attrs.isEmpty()) {
            return false;
        }
        for (String key : attrs.keySet()) {
            if ("forceString".equalsIgnoreCase(key)) {
                return true;
            }
        }
        return false;
    }

    private static List<String> captureStackFrames(int limit) {
        return STACK_WALKER.walk(
                stream ->
                        stream.limit(limit)
                                .map(f -> f.getClassName() + "#" + f.getMethodName())
                                .toList());
    }
}

package io.xdr.rasp.detectors;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * JVM deserialization gadget hierarchy and live call-stack detector.
 *
 * <p>Walks the full runtime superclass and transitive interface hierarchy of each resolved
 * {@link Class} (catching renamed subclasses implementing dangerous gadget types such as
 * {@code javax.xml.transform.Templates} or {@code java.lang.reflect.InvocationHandler}) and
 * correlates with live {@link StackWalker} frames (e.g., {@code ObjectInputStream.readObject},
 * {@code PriorityQueue}).
 */
public final class DeserializationDetector {

    private static final StackWalker STACK_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private static final int STACK_SCAN_LIMIT = 256;
    private static final int TELEMETRY_FRAME_LIMIT = 24;

    private static final Set<String> DANGEROUS_HIERARCHY_TYPES =
            Set.of(
                    "javax.xml.transform.Templates",
                    "com.sun.org.apache.xalan.internal.xsltc.runtime.AbstractTranslet",
                    "org.apache.xalan.xsltc.runtime.AbstractTranslet",
                    "java.lang.reflect.InvocationHandler",
                    "javax.naming.spi.ObjectFactory",
                    "javax.script.ScriptEngineFactory",
                    "javax.sql.RowSet",
                    "org.apache.commons.collections.Transformer",
                    "org.apache.commons.collections4.Transformer",
                    "org.springframework.beans.factory.BeanFactory");

    private static final Set<String> DESER_STACK_MARKERS =
            Set.of(
                    "java.io.ObjectInputStream",
                    "java.beans.XMLDecoder",
                    "com.fasterxml.jackson.databind",
                    "com.alibaba.fastjson",
                    "org.yaml.snakeyaml");

    private final RaspRuntimeClient client;

    public DeserializationDetector(RaspRuntimeClient client) {
        this.client = Objects.requireNonNull(client, "client");
    }

    /**
     * Walks the complete runtime superclass and transitive interface hierarchy of {@code clazz}.
     */
    public static List<String> collectHierarchy(Class<?> clazz) {
        if (clazz == null) {
            return Collections.emptyList();
        }
        Set<String> visited = new LinkedHashSet<>();
        Deque<Class<?>> queue = new ArrayDeque<>();

        Class<?> sup = clazz.getSuperclass();
        if (sup != null && sup != Object.class) {
            queue.add(sup);
        }
        for (Class<?> iface : clazz.getInterfaces()) {
            queue.add(iface);
        }

        while (!queue.isEmpty()) {
            Class<?> current = queue.poll();
            if (current == null || current == Object.class) {
                continue;
            }
            String name = current.getName();
            if (!visited.add(name)) {
                continue;
            }
            Class<?> parent = current.getSuperclass();
            if (parent != null && parent != Object.class) {
                queue.add(parent);
            }
            for (Class<?> iface : current.getInterfaces()) {
                queue.add(iface);
            }
        }
        return new ArrayList<>(visited);
    }

    /** Evaluates a resolved {@link Class} during deserialization. */
    public Verdict checkResolveClass(Class<?> resolvedClass) {
        if (resolvedClass == null) {
            return Verdict.allow();
        }
        return checkResolveClass(resolvedClass.getName(), resolvedClass);
    }

    /** Evaluates a class name and optional resolved {@link Class} during deserialization. */
    public Verdict checkResolveClass(String className, Class<?> resolvedClass) {
        String effectiveName =
                (className != null && !className.isEmpty())
                        ? className
                        : (resolvedClass != null ? resolvedClass.getName() : "");
        if (effectiveName.isEmpty()) {
            return Verdict.allow();
        }

        List<String> hierarchy = new ArrayList<>(collectHierarchy(resolvedClass));
        StackSnapshot stack = inspectStack();

        // Correlate PriorityQueue deserialization chains on the live call stack.
        if (stack.hasPriorityQueue && !hierarchy.contains("java.util.PriorityQueue")) {
            hierarchy.add("java.util.PriorityQueue");
        }

        // Path A: Rust multi-runtime DeserTarget gadget & policy prefix evaluation.
        Verdict pathA =
                client.evaluateDeserTarget(ContextHolder.current(), effectiveName, hierarchy, "");
        client.enforceVerdict(pathA, "Deserialization target (" + effectiveName + ")", null);

        // Path B: Runtime superclass/interface hierarchy gadget correlation for renamed subclasses.
        String matchedGadgetBase = findDangerousHierarchyType(effectiveName, hierarchy);
        if (matchedGadgetBase != null) {
            String summary =
                    "Deserialization class "
                            + effectiveName
                            + " implements/extends gadget type "
                            + matchedGadgetBase
                            + (stack.inDeserialization ? " inside active readObject stack" : "");
            Verdict pathB =
                    client.reportVmDetection(
                            ContextHolder.current(),
                            "jvm.deser.gadget_hierarchy",
                            "deserialization",
                            true,
                            summary,
                            effectiveName + " -> " + matchedGadgetBase,
                            stack.frames,
                            "");
            client.enforceVerdict(pathB, summary, null);
            return pathB;
        }

        if (stack.hasPriorityQueue
                && isNonJdkComparator(effectiveName, hierarchy)) {
            String summary =
                    "PriorityQueue deserialization paired with non-JDK Comparator " + effectiveName;
            Verdict pathB =
                    client.reportVmDetection(
                            ContextHolder.current(),
                            "jvm.deser.pq_comparator",
                            "deserialization",
                            true,
                            summary,
                            effectiveName,
                            stack.frames,
                            "");
            client.enforceVerdict(pathB, summary, null);
            return pathB;
        }

        return pathA;
    }

    /** Evaluates dynamic proxy interfaces resolved via {@code ObjectInputStream.resolveProxyClass}. */
    public Verdict checkResolveProxyClass(String[] interfaceNames) {
        if (interfaceNames == null || interfaceNames.length == 0) {
            return Verdict.allow();
        }
        List<String> ifaces = new ArrayList<>(interfaceNames.length);
        Collections.addAll(ifaces, interfaceNames);

        Verdict pathA =
                client.evaluateDeserTarget(
                        ContextHolder.current(), "java.lang.reflect.Proxy", ifaces, "");
        client.enforceVerdict(pathA, "Deserialization proxy interfaces " + ifaces, null);

        for (String iface : ifaces) {
            if (DANGEROUS_HIERARCHY_TYPES.contains(iface)) {
                StackSnapshot stack = inspectStack();
                String summary = "Deserialization dynamic proxy targets gadget interface " + iface;
                Verdict pathB =
                        client.reportVmDetection(
                                ContextHolder.current(),
                                "jvm.deser.proxy_gadget",
                                "deserialization",
                                true,
                                summary,
                                iface,
                                stack.frames,
                                "");
                client.enforceVerdict(pathB, summary, null);
                return pathB;
            }
        }
        return pathA;
    }

    /** Creates an {@link ObjectInputStream} guarded by this detector on every class resolution. */
    public ObjectInputStream wrapObjectInputStream(InputStream in) throws IOException {
        return new GuardedObjectInputStream(in, this);
    }

    private static String findDangerousHierarchyType(String className, List<String> hierarchy) {
        if (DANGEROUS_HIERARCHY_TYPES.contains(className)) {
            return className;
        }
        for (String ancestor : hierarchy) {
            if (DANGEROUS_HIERARCHY_TYPES.contains(ancestor)) {
                return ancestor;
            }
        }
        return null;
    }

    private static boolean isNonJdkComparator(String className, List<String> hierarchy) {
        if (className.startsWith("java.lang.") || className.startsWith("java.util.")) {
            return false;
        }
        return hierarchy.contains("java.util.Comparator") || className.endsWith("Comparator");
    }

    private static StackSnapshot inspectStack() {
        return STACK_WALKER.walk(
                stream -> {
                    List<String> frames = new ArrayList<>(TELEMETRY_FRAME_LIMIT);
                    boolean inDeser = false;
                    boolean hasPriorityQueue = false;
                    var it = stream.limit(STACK_SCAN_LIMIT).iterator();
                    while (it.hasNext()) {
                        StackWalker.StackFrame f = it.next();
                        String cls = f.getClassName();
                        if (frames.size() < TELEMETRY_FRAME_LIMIT) {
                            frames.add(cls + "#" + f.getMethodName());
                        }
                        if ("java.util.PriorityQueue".equals(cls)) {
                            hasPriorityQueue = true;
                        }
                        if (!inDeser) {
                            for (String marker : DESER_STACK_MARKERS) {
                                if (cls.startsWith(marker)) {
                                    inDeser = true;
                                    break;
                                }
                            }
                        }
                    }
                    return new StackSnapshot(frames, inDeser, hasPriorityQueue);
                });
    }

    private record StackSnapshot(
            List<String> frames, boolean inDeserialization, boolean hasPriorityQueue) {}

    /**
     * Drop-in {@link ObjectInputStream} subclass enforcing {@link DeserializationDetector}
     * inside {@link #resolveClass(ObjectStreamClass)} and {@link #resolveProxyClass(String[])}.
     */
    public static final class GuardedObjectInputStream extends ObjectInputStream {
        private final DeserializationDetector detector;

        public GuardedObjectInputStream(InputStream in, DeserializationDetector detector)
                throws IOException {
            super(in);
            this.detector = Objects.requireNonNull(detector, "detector");
        }

        @Override
        protected Class<?> resolveClass(ObjectStreamClass desc)
                throws IOException, ClassNotFoundException {
            // Check declared class name first before resolution triggers static initializers.
            detector.checkResolveClass(desc.getName(), null);
            Class<?> resolved = super.resolveClass(desc);
            // Walk real runtime superclass & transitive interfaces on the resolved Class<?>.
            detector.checkResolveClass(desc.getName(), resolved);
            return resolved;
        }

        @Override
        protected Class<?> resolveProxyClass(String[] interfaces)
                throws IOException, ClassNotFoundException {
            detector.checkResolveProxyClass(interfaces);
            return super.resolveProxyClass(interfaces);
        }
    }
}

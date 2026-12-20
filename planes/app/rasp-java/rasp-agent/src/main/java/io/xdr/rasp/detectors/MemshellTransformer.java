package io.xdr.rasp.detectors;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.RaspSecurityException;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.lang.instrument.ClassFileTransformer;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * OW2 ASM 9.7.1 {@link ClassFileTransformer} for codeless dynamic JVM memory-shell detection,
 * bounded native SHA-256 {@code DumpStore} forensic staging, and targeted method-entry spy
 * bytecode weaving.
 *
 * <p>Compatible with JDK 8–23 classfile formats (up to classfile major version 67 via
 * {@link Opcodes#ASM9}) and uses zero {@code synchronized} blocks (Virtual-Thread safe).
 */
public final class MemshellTransformer implements ClassFileTransformer {

    /** Strict upper bound on retained {@code className -> dump_id} entries (bounded LRU). */
    public static final int MAX_STAGED_DUMPS = 1024;

    /**
     * Default targeted JDK and web-container ASM method-entry hook profiles enabled automatically
     * by {@link io.xdr.rasp.agent.RaspPremain}.
     */
    public static final Map<String, Set<String>> DEFAULT_HOOK_PROFILES =
            Map.of(
                    "java/lang/ProcessBuilder", Set.of("start"),
                    "java/io/ObjectInputStream", Set.of("resolveClass", "resolveProxyClass"),
                    "javax/naming/InitialContext", Set.of("lookup"),
                    "jakarta/servlet/ServletContext", Set.of("addFilter", "addServlet"),
                    "javax/servlet/ServletContext", Set.of("addFilter", "addServlet"),
                    "org/springframework/web/servlet/handler/AbstractHandlerMethodMapping",
                            Set.of("registerMapping"));

    private static final String SPY_DISPATCHER_INTERNAL = "io/xdr/rasp/spy/SpyDispatcher";
    private static final String SPY_METHOD_ENTRY_DESC =
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[Ljava/lang/Object;)V";

    private static final StackWalker STACK_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private final RaspRuntimeClient client;
    private final Set<String> instrumentClassPrefixes;
    private final Map<String, Set<String>> hookProfiles;
    private final ReentrantReadWriteLock stagedDumpsLock = new ReentrantReadWriteLock();
    private final LinkedHashMap<String, String> stagedDumps = new LinkedHashMap<>();
    private final AtomicReference<String> lastDumpId = new AtomicReference<>();

    public MemshellTransformer(RaspRuntimeClient client) {
        this(client, Collections.emptySet(), DEFAULT_HOOK_PROFILES);
    }

    public MemshellTransformer(RaspRuntimeClient client, Set<String> instrumentClassPrefixes) {
        this(client, instrumentClassPrefixes, DEFAULT_HOOK_PROFILES);
    }

    public MemshellTransformer(
            RaspRuntimeClient client,
            Set<String> instrumentClassPrefixes,
            Map<String, Set<String>> hookProfiles) {
        this.client = Objects.requireNonNull(client, "client");
        this.instrumentClassPrefixes =
                instrumentClassPrefixes == null
                        ? Collections.emptySet()
                        : Set.copyOf(instrumentClassPrefixes);
        if (hookProfiles == null || hookProfiles.isEmpty()) {
            this.hookProfiles = Collections.emptyMap();
        } else {
            Map<String, Set<String>> copy = new LinkedHashMap<>();
            for (Map.Entry<String, Set<String>> entry : hookProfiles.entrySet()) {
                if (entry.getKey() != null
                        && !entry.getKey().isBlank()
                        && entry.getValue() != null
                        && !entry.getValue().isEmpty()) {
                    copy.put(entry.getKey().replace('.', '/'), Set.copyOf(entry.getValue()));
                }
            }
            this.hookProfiles = Collections.unmodifiableMap(copy);
        }
    }

    /** Returns the active targeted ASM hook profiles ({@code internalClassName -> methodNames}). */
    public Map<String, Set<String>> hookProfiles() {
        return hookProfiles;
    }

    /** Returns the most recently staged 64-char SHA-256 bytecode {@code dump_id}, if any. */
    public String lastStagedDumpId() {
        return lastDumpId.get();
    }

    /** Returns an immutable snapshot of {@code className -> dump_id} staged by this transformer. */
    public Map<String, String> stagedDumpIds() {
        stagedDumpsLock.readLock().lock();
        try {
            return Map.copyOf(stagedDumps);
        } finally {
            stagedDumpsLock.readLock().unlock();
        }
    }

    /**
     * Returns {@code true} when an already-loaded runtime {@link Class} matches any active hook
     * profile or custom instrumentation prefix (used for safe retransformation at attach time).
     */
    public boolean matchesHookProfile(Class<?> loadedClass) {
        if (loadedClass == null || loadedClass.isPrimitive() || loadedClass.isArray()) {
            return false;
        }
        String internalName = loadedClass.getName().replace('.', '/');
        if (isAgentInternalClass(loadedClass.getClassLoader(), internalName)) {
            return false;
        }
        if (hookProfiles.containsKey(internalName) || shouldInstrument(internalName)) {
            return true;
        }
        Class<?> sup = loadedClass.getSuperclass();
        if (sup != null && hookProfiles.containsKey(sup.getName().replace('.', '/'))) {
            return true;
        }
        for (Class<?> iface : loadedClass.getInterfaces()) {
            if (hookProfiles.containsKey(iface.getName().replace('.', '/'))) {
                return true;
            }
        }
        return false;
    }

    @Override
    public byte[] transform(
            ClassLoader loader,
            String className,
            Class<?> classBeingRedefined,
            ProtectionDomain protectionDomain,
            byte[] classfileBuffer) {
        if (classfileBuffer == null || !isJvmClassMagic(classfileBuffer)) {
            return null;
        }
        String normalizedName = normalizeInternalName(className, classfileBuffer);
        if (isAgentInternalClass(loader, normalizedName)) {
            return null;
        }

        boolean skipMemshellScan =
                isInternalAgentOrJdkSynthetic(loader, className, normalizedName, classfileBuffer);
        if (!skipMemshellScan
                && isCodeless(loader, normalizedName, classBeingRedefined, protectionDomain)) {
            Verdict verdict =
                    client.evaluateJvmClassLoad(
                            ContextHolder.current(), normalizedName, false, classfileBuffer);
            if (verdict.shouldBlock() || verdict.shouldEmitEvent()) {
                String dumpId = client.stageClassDump(normalizedName, classfileBuffer);
                if (dumpId != null && !dumpId.isEmpty()) {
                    recordStagedDump(normalizedName, dumpId);
                    // Emit Path B VM detection report carrying the forensic runtime_dump_id.
                    client.reportVmDetection(
                            ContextHolder.current(),
                            "jvm.memshell.bytecode_dump",
                            "jvm_memshell",
                            verdict.shouldBlock(),
                            "Codeless dynamic class staged and flagged: " + normalizedName,
                            "class=" + normalizedName + " rule=" + verdict.ruleId(),
                            captureStackFrames(16),
                            dumpId);
                }
                if (verdict.shouldBlock()) {
                    throw new RaspSecurityException(
                            verdict,
                            "Codeless dynamic memshell class blocked: " + normalizedName,
                            dumpId);
                }
            }
        }

        Set<String> targetMethods =
                resolveInstrumentationTargetMethods(normalizedName, classfileBuffer);
        if (targetMethods != null) {
            return instrumentMethodEntry(classfileBuffer, targetMethods);
        }
        return null;
    }

    /**
     * Instruments target methods of {@code classfileBuffer} using OW2 ASM 9.7.1, injecting a
     * lock-free {@code SpyDispatcher.onMethodEntry(owner, name, desc, args)} call at method entry
     * carrying {@code this} (for instance methods) and boxed parameter values in {@code args}.
     *
     * @param classfileBuffer valid {@code 0xCAFEBABE} JVM classfile bytes
     * @param targetMethods method names to instrument (empty set instruments all concrete non-constructor methods)
     * @return transformed classfile bytes ready for JVM loading and verification
     */
    public static byte[] instrumentMethodEntry(byte[] classfileBuffer, Set<String> targetMethods) {
        Objects.requireNonNull(classfileBuffer, "classfileBuffer");
        ClassReader reader = new ClassReader(classfileBuffer);
        ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
        Set<String> filter = targetMethods == null ? Collections.emptySet() : targetMethods;

        ClassVisitor visitor =
                new ClassVisitor(Opcodes.ASM9, writer) {
                    private String ownerName = "";

                    @Override
                    public void visit(
                            int version,
                            int access,
                            String name,
                            String signature,
                            String superName,
                            String[] interfaces) {
                        this.ownerName = name;
                        super.visit(version, access, name, signature, superName, interfaces);
                    }

                    @Override
                    public MethodVisitor visitMethod(
                            int access,
                            String name,
                            String descriptor,
                            String signature,
                            String[] exceptions) {
                        MethodVisitor mv =
                                super.visitMethod(access, name, descriptor, signature, exceptions);
                        if (mv == null) {
                            return null;
                        }
                        boolean isConcrete =
                                (access
                                                & (Opcodes.ACC_ABSTRACT
                                                        | Opcodes.ACC_NATIVE
                                                        | Opcodes.ACC_SYNTHETIC
                                                        | Opcodes.ACC_BRIDGE))
                                        == 0;
                        boolean isConstructor = "<init>".equals(name) || "<clinit>".equals(name);
                        boolean matched =
                                isConcrete
                                        && !isConstructor
                                        && (filter.isEmpty() || filter.contains(name));
                        if (!matched) {
                            return mv;
                        }
                        String owner = this.ownerName;
                        return new MethodVisitor(Opcodes.ASM9, mv) {
                            @Override
                            public void visitCode() {
                                super.visitCode();
                                super.visitLdcInsn(owner);
                                super.visitLdcInsn(name);
                                super.visitLdcInsn(descriptor);
                                emitPushArgsArray(mv, access, descriptor);
                                super.visitMethodInsn(
                                        Opcodes.INVOKESTATIC,
                                        SPY_DISPATCHER_INTERNAL,
                                        "onMethodEntry",
                                        SPY_METHOD_ENTRY_DESC,
                                        false);
                            }
                        };
                    }
                };

        reader.accept(visitor, 0);
        return writer.toByteArray();
    }

    public static boolean isJvmClassMagic(byte[] buf) {
        return buf != null
                && buf.length >= 4
                && buf[0] == (byte) 0xCA
                && buf[1] == (byte) 0xFE
                && buf[2] == (byte) 0xBA
                && buf[3] == (byte) 0xBE;
    }

    public static boolean isCodeless(ProtectionDomain protectionDomain) {
        if (protectionDomain == null) {
            return true;
        }
        CodeSource codeSource = protectionDomain.getCodeSource();
        return codeSource == null || codeSource.getLocation() == null;
    }

    /**
     * Determines whether a class lacks a verified on-disk/JAR backing {@code .class} resource.
     *
     * <p>When {@code classBeingRedefined == null}, verifies {@code loader.getResource(name + ".class")}
     * in addition to {@link ProtectionDomain#getCodeSource()} so an in-memory memory shell defined
     * with a borrowed legitimate {@link ProtectionDomain} is still treated as codeless.
     */
    public static boolean isCodeless(
            ClassLoader loader,
            String normalizedName,
            Class<?> classBeingRedefined,
            ProtectionDomain protectionDomain) {
        if (isCodeless(protectionDomain)) {
            return true;
        }
        if (classBeingRedefined == null) {
            return !hasBackedClassResource(loader, normalizedName);
        }
        return false;
    }

    void recordStagedDump(String className, String dumpId) {
        if (className == null || className.isEmpty() || dumpId == null || dumpId.isEmpty()) {
            return;
        }
        stagedDumpsLock.writeLock().lock();
        try {
            stagedDumps.remove(className);
            stagedDumps.put(className, dumpId);
            while (stagedDumps.size() > MAX_STAGED_DUMPS) {
                var it = stagedDumps.entrySet().iterator();
                if (!it.hasNext()) {
                    break;
                }
                it.next();
                it.remove();
            }
        } finally {
            stagedDumpsLock.writeLock().unlock();
        }
        lastDumpId.set(dumpId);
    }

    private Set<String> resolveInstrumentationTargetMethods(
            String normalizedName, byte[] classfileBuffer) {
        if (shouldInstrument(normalizedName)) {
            return Collections.emptySet();
        }
        if (hookProfiles.isEmpty()) {
            return null;
        }
        Set<String> matched = null;
        Set<String> direct = hookProfiles.get(normalizedName);
        if (direct != null) {
            matched = new LinkedHashSet<>(direct);
        }
        try {
            ClassReader headerReader = new ClassReader(classfileBuffer);
            String superName = headerReader.getSuperName();
            if (superName != null) {
                Set<String> superMethods = hookProfiles.get(superName);
                if (superMethods != null) {
                    if (matched == null) {
                        matched = new LinkedHashSet<>();
                    }
                    matched.addAll(superMethods);
                }
            }
            String[] interfaces = headerReader.getInterfaces();
            if (interfaces != null) {
                for (String iface : interfaces) {
                    Set<String> ifaceMethods = hookProfiles.get(iface);
                    if (ifaceMethods != null) {
                        if (matched == null) {
                            matched = new LinkedHashSet<>();
                        }
                        matched.addAll(ifaceMethods);
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Fallback to direct match only if bytecode header cannot be parsed.
        }
        return matched;
    }

    private boolean shouldInstrument(String internalName) {
        if (instrumentClassPrefixes.isEmpty() || internalName.isEmpty()) {
            return false;
        }
        for (String prefix : instrumentClassPrefixes) {
            if (internalName.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasBackedClassResource(ClassLoader loader, String normalizedName) {
        if (loader == null || normalizedName == null || normalizedName.isEmpty()) {
            return false;
        }
        try {
            return loader.getResource(normalizedName + ".class") != null;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static boolean isTrustedLoader(ClassLoader loader) {
        return loader == null || loader == MemshellTransformer.class.getClassLoader();
    }

    private static boolean isAgentInternalClass(ClassLoader loader, String internalName) {
        return isTrustedLoader(loader)
                && internalName != null
                && internalName.startsWith("io/xdr/rasp/");
    }

    /**
     * Exempts agent/JDK bootstrap classes, genuine JDK dynamic proxies generated by
     * {@code Proxy}/{@code ProxyGenerator}, and genuine {@code LambdaMetafactory} hidden classes
     * from codeless memshell inspection.
     *
     * <p>Internal prefixes ({@code io/xdr/rasp/}, {@code java/}, {@code javax/}, {@code sun/},
     * {@code jdk/internal/}, {@code jdk/proxy}) are ONLY exempted when loaded by the Bootstrap
     * ClassLoader ({@code loader == null}) or the agent's own ClassLoader. Arbitrary user-loaded
     * classes containing {@code $$Lambda} or merely extending {@code java/lang/reflect/Proxy}
     * outside JDK {@code ProxyGenerator} are NEVER exempted.
     */
    static boolean isInternalAgentOrJdkSynthetic(
            ClassLoader loader,
            String rawClassName,
            String internalName,
            byte[] classfileBuffer) {
        if (internalName == null || internalName.isEmpty()) {
            return false;
        }
        if (isTrustedLoader(loader)) {
            if (internalName.startsWith("io/xdr/rasp/")
                    || internalName.startsWith("java/")
                    || internalName.startsWith("javax/")
                    || internalName.startsWith("sun/")
                    || internalName.startsWith("jdk/internal/")
                    || internalName.startsWith("jdk/proxy")) {
                return true;
            }
        }
        // Exempt genuine JDK dynamic proxy classes (extending java/lang/reflect/Proxy)
        // ONLY when generated on-stack by Bootstrap-loaded JDK Proxy/ProxyGenerator internals.
        if (isJdkDynamicProxy(classfileBuffer)) {
            return true;
        }
        // Only exempt genuine JDK hidden lambda classes generated on-stack by LambdaMetafactory
        // (JVM passes rawClassName == null for hidden classes and sets ACC_SYNTHETIC).
        return rawClassName == null
                && internalName.contains("$$Lambda")
                && hasSyntheticClassFlag(classfileBuffer)
                && isLambdaMetafactoryOnStack();
    }

    private static boolean isJdkDynamicProxy(byte[] classfileBuffer) {
        return hasSuperName(classfileBuffer, "java/lang/reflect/Proxy")
                && isJdkProxyGeneratorOnStack();
    }

    private static boolean hasSuperName(byte[] classfileBuffer, String expectedSuperName) {
        try {
            String superName = new ClassReader(classfileBuffer).getSuperName();
            return superName != null && expectedSuperName.equals(superName);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static boolean isJdkProxyGeneratorOnStack() {
        return STACK_WALKER.walk(
                stream ->
                        stream.limit(32)
                                .anyMatch(MemshellTransformer::isJdkProxyGeneratorFrame));
    }

    private static boolean isJdkProxyGeneratorFrame(StackWalker.StackFrame frame) {
        Class<?> declaring = frame.getDeclaringClass();
        if (declaring.getClassLoader() != null) {
            return false;
        }
        String cls = declaring.getName();
        return "java.lang.reflect.Proxy".equals(cls)
                || cls.startsWith("java.lang.reflect.Proxy$")
                || "java.lang.reflect.ProxyGenerator".equals(cls)
                || "sun.misc.ProxyGenerator".equals(cls)
                || cls.startsWith("jdk.proxy");
    }

    private static boolean hasSyntheticClassFlag(byte[] classfileBuffer) {
        try {
            return (new ClassReader(classfileBuffer).getAccess() & Opcodes.ACC_SYNTHETIC) != 0;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static boolean isLambdaMetafactoryOnStack() {
        return STACK_WALKER.walk(
                stream ->
                        stream.limit(32)
                                .map(StackWalker.StackFrame::getClassName)
                                .anyMatch(
                                        cls ->
                                                "java.lang.invoke.InnerClassLambdaMetafactory"
                                                                .equals(cls)
                                                        || "java.lang.invoke.LambdaMetafactory"
                                                                .equals(cls)));
    }

    private static String normalizeInternalName(String className, byte[] classfileBuffer) {
        if (className != null && !className.isBlank()) {
            return className.replace('.', '/');
        }
        try {
            return new ClassReader(classfileBuffer).getClassName();
        } catch (RuntimeException ignored) {
            return "anonymous/DynamicClass";
        }
    }

    private static void emitPushArgsArray(MethodVisitor mv, int access, String descriptor) {
        boolean isStatic = (access & Opcodes.ACC_STATIC) != 0;
        Type[] argTypes = Type.getArgumentTypes(descriptor);
        int totalLen = argTypes.length + (isStatic ? 0 : 1);
        if (totalLen == 0) {
            mv.visitInsn(Opcodes.ACONST_NULL);
            return;
        }
        pushIntConst(mv, totalLen);
        mv.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        int arrayIdx = 0;
        int localIdx = 0;
        if (!isStatic) {
            mv.visitInsn(Opcodes.DUP);
            pushIntConst(mv, arrayIdx++);
            mv.visitVarInsn(Opcodes.ALOAD, 0);
            mv.visitInsn(Opcodes.AASTORE);
            localIdx = 1;
        }
        for (Type argType : argTypes) {
            mv.visitInsn(Opcodes.DUP);
            pushIntConst(mv, arrayIdx++);
            emitLoadBoxedArg(mv, argType, localIdx);
            mv.visitInsn(Opcodes.AASTORE);
            localIdx += argType.getSize();
        }
    }

    private static void emitLoadBoxedArg(MethodVisitor mv, Type type, int localIdx) {
        switch (type.getSort()) {
            case Type.BOOLEAN -> {
                mv.visitVarInsn(Opcodes.ILOAD, localIdx);
                mv.visitMethodInsn(
                        Opcodes.INVOKESTATIC,
                        "java/lang/Boolean",
                        "valueOf",
                        "(Z)Ljava/lang/Boolean;",
                        false);
            }
            case Type.BYTE -> {
                mv.visitVarInsn(Opcodes.ILOAD, localIdx);
                mv.visitMethodInsn(
                        Opcodes.INVOKESTATIC,
                        "java/lang/Byte",
                        "valueOf",
                        "(B)Ljava/lang/Byte;",
                        false);
            }
            case Type.CHAR -> {
                mv.visitVarInsn(Opcodes.ILOAD, localIdx);
                mv.visitMethodInsn(
                        Opcodes.INVOKESTATIC,
                        "java/lang/Character",
                        "valueOf",
                        "(C)Ljava/lang/Character;",
                        false);
            }
            case Type.SHORT -> {
                mv.visitVarInsn(Opcodes.ILOAD, localIdx);
                mv.visitMethodInsn(
                        Opcodes.INVOKESTATIC,
                        "java/lang/Short",
                        "valueOf",
                        "(S)Ljava/lang/Short;",
                        false);
            }
            case Type.INT -> {
                mv.visitVarInsn(Opcodes.ILOAD, localIdx);
                mv.visitMethodInsn(
                        Opcodes.INVOKESTATIC,
                        "java/lang/Integer",
                        "valueOf",
                        "(I)Ljava/lang/Integer;",
                        false);
            }
            case Type.LONG -> {
                mv.visitVarInsn(Opcodes.LLOAD, localIdx);
                mv.visitMethodInsn(
                        Opcodes.INVOKESTATIC,
                        "java/lang/Long",
                        "valueOf",
                        "(J)Ljava/lang/Long;",
                        false);
            }
            case Type.FLOAT -> {
                mv.visitVarInsn(Opcodes.FLOAD, localIdx);
                mv.visitMethodInsn(
                        Opcodes.INVOKESTATIC,
                        "java/lang/Float",
                        "valueOf",
                        "(F)Ljava/lang/Float;",
                        false);
            }
            case Type.DOUBLE -> {
                mv.visitVarInsn(Opcodes.DLOAD, localIdx);
                mv.visitMethodInsn(
                        Opcodes.INVOKESTATIC,
                        "java/lang/Double",
                        "valueOf",
                        "(D)Ljava/lang/Double;",
                        false);
            }
            default -> mv.visitVarInsn(Opcodes.ALOAD, localIdx);
        }
    }

    private static void pushIntConst(MethodVisitor mv, int value) {
        if (value >= 0 && value <= 5) {
            mv.visitInsn(Opcodes.ICONST_0 + value);
        } else if (value >= Byte.MIN_VALUE && value <= Byte.MAX_VALUE) {
            mv.visitIntInsn(Opcodes.BIPUSH, value);
        } else if (value >= Short.MIN_VALUE && value <= Short.MAX_VALUE) {
            mv.visitIntInsn(Opcodes.SIPUSH, value);
        } else {
            mv.visitLdcInsn(value);
        }
    }

    private static List<String> captureStackFrames(int limit) {
        return STACK_WALKER.walk(
                stream ->
                        stream.limit(limit)
                                .map(f -> f.getClassName() + "#" + f.getMethodName())
                                .toList());
    }
}

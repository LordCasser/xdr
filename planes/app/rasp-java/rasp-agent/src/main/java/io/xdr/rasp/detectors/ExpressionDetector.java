package io.xdr.rasp.detectors;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Live JVM {@link StackWalker} expression-injection correlation detector.
 *
 * <p>Blocks dangerous sink invocations (command execution, high-risk reflection targets such as
 * {@code java.lang.Runtime}, {@code ProcessBuilder}, {@code ClassLoader}, {@code Method},
 * {@code ScriptEngineManager}, {@code InitialContext}, {@code Unsafe}, {@code System},
 * {@code URLClassLoader}) whenever an expression engine frame (SpEL, OGNL, MVEL, Jakarta/Tomcat
 * EL, JEXL, FreeMarker, Velocity, Groovy, BeanShell, Thymeleaf, {@code javax.script}) is active
 * within the top 256 frames of the call stack. Benign bean-getter reflection (e.g., SpEL property
 * access on domain DTOs) is intentionally permitted.
 */
public final class ExpressionDetector {

    private static final StackWalker STACK_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private static final int STACK_SCAN_LIMIT = 256;
    private static final int TELEMETRY_FRAME_LIMIT = 24;

    private static final List<String> EXPRESSION_ENGINE_PREFIXES =
            List.of(
                    "org.springframework.expression.spel.",
                    "ognl.",
                    "org.apache.commons.ognl.",
                    "org.mvel2.",
                    "org.apache.el.",
                    "com.sun.el.",
                    "jakarta.el.",
                    "javax.el.",
                    "org.apache.commons.jexl",
                    "freemarker.core.",
                    "org.apache.velocity.runtime.parser.",
                    "groovy.lang.GroovyShell",
                    "org.codehaus.groovy.",
                    "org.apache.groovy.",
                    "bsh.",
                    "org.thymeleaf.",
                    "javax.script.");

    private static final Set<String> HIGH_RISK_REFLECTION_CLASSES =
            Set.of(
                    "java.lang.Runtime",
                    "java.lang.ProcessBuilder",
                    "java.lang.ClassLoader",
                    "javax.script.ScriptEngineManager",
                    "javax.naming.InitialContext",
                    "sun.misc.Unsafe",
                    "java.lang.System",
                    "java.net.URLClassLoader",
                    "java.lang.reflect.Method");

    private static final Set<String> HIGH_RISK_REFLECTION_MEMBERS =
            Set.of("defineClass", "getRuntime", "loadLibrary");

    private final RaspRuntimeClient client;

    public ExpressionDetector(RaspRuntimeClient client) {
        this.client = Objects.requireNonNull(client, "client");
    }

    /**
     * Checks whether an expression evaluation engine frame is currently on the live JVM call stack
     * during a high-risk reflective invocation (e.g. {@code Runtime.exec}, {@code ProcessBuilder},
     * {@code ClassLoader.defineClass}, {@code Method.invoke}). Benign bean-getter reflection is
     * allowed without walking the stack.
     */
    public Verdict checkReflectionInvoke(String targetClass, String memberName) {
        if (!isHighRiskReflectionTarget(targetClass, memberName)) {
            return Verdict.allow();
        }
        String normalizedClass = normalizeClassName(targetClass);
        String target =
                normalizedClass
                        + (memberName == null || memberName.isEmpty() ? "" : "#" + memberName);
        return checkSinkExecution("reflection_invoke", target);
    }

    /**
     * Returns {@code true} when {@code targetClass} or {@code memberName} corresponds to a
     * high-risk reflection gadget sink rather than benign bean property access.
     */
    public static boolean isHighRiskReflectionTarget(String targetClass, String memberName) {
        String normalizedClass = normalizeClassName(targetClass);
        if (!normalizedClass.isEmpty() && HIGH_RISK_REFLECTION_CLASSES.contains(normalizedClass)) {
            return true;
        }
        if (memberName != null && !memberName.isEmpty()) {
            return HIGH_RISK_REFLECTION_MEMBERS.contains(memberName.trim());
        }
        return false;
    }

    /**
     * Checks whether an expression evaluation engine frame is currently on the live JVM call stack
     * during command execution ({@code ProcessBuilder.start} / {@code Runtime.exec}).
     */
    public Verdict checkProcessExecution(String command) {
        return checkSinkExecution("process_exec", command == null ? "" : command);
    }

    /**
     * Walks the live JVM call stack using {@link StackWalker} (up to 256 frames) and blocks if any
     * expression engine package frame is present while invoking {@code sinkOperation}.
     */
    public Verdict checkSinkExecution(String sinkOperation, String targetDetail) {
        StackMatch match = scanLiveStack();
        if (match == null) {
            return Verdict.allow();
        }
        String summary =
                "Expression engine frame `"
                        + match.matchedFrame
                        + "` invoked dangerous sink `"
                        + sinkOperation
                        + "` ("
                        + targetDetail
                        + ")";
        String evidence = match.matchedFrame + " -> " + sinkOperation + ":" + targetDetail;
        Verdict verdict =
                client.reportVmDetection(
                        ContextHolder.current(),
                        "jvm.expr.stack_correlation",
                        "expression_injection",
                        true,
                        summary,
                        evidence,
                        match.frames,
                        "");
        client.enforceVerdict(verdict, summary, null);
        return verdict;
    }

    /** Returns the first expression-engine frame name on the current stack, or {@code null}. */
    public static String findExpressionFrameOnStack() {
        StackMatch match = scanLiveStack();
        return match == null ? null : match.matchedFrame;
    }

    /** Returns {@code true} when {@code className} belongs to a tracked expression engine package. */
    public static boolean isExpressionEngineClass(String className) {
        if (className == null || className.isEmpty()) {
            return false;
        }
        for (String prefix : EXPRESSION_ENGINE_PREFIXES) {
            if (className.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static StackMatch scanLiveStack() {
        return STACK_WALKER.walk(
                stream -> {
                    List<String> frames = new ArrayList<>(TELEMETRY_FRAME_LIMIT);
                    String matched = null;
                    var it = stream.limit(STACK_SCAN_LIMIT).iterator();
                    while (it.hasNext()) {
                        StackWalker.StackFrame frame = it.next();
                        String className = frame.getClassName();
                        String formatted = className + "#" + frame.getMethodName();
                        if (frames.size() < TELEMETRY_FRAME_LIMIT) {
                            frames.add(formatted);
                        }
                        if (matched == null && isExpressionEngineClass(className)) {
                            matched = formatted;
                        }
                    }
                    return matched == null ? null : new StackMatch(matched, frames);
                });
    }

    private static String normalizeClassName(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        return raw.trim().replace('/', '.');
    }

    private record StackMatch(String matchedFrame, List<String> frames) {}
}

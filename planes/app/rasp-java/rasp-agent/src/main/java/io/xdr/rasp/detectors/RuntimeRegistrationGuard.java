package io.xdr.rasp.detectors;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.util.List;
import java.util.Objects;

/**
 * Runtime web component registration guard blocking mid-request Filter, Servlet, Listener,
 * Tomcat Valve, and Spring MVC {@code registerMapping} memory-shell injections while permitting
 * legitimate container startup registrations when no HTTP request is active.
 */
public final class RuntimeRegistrationGuard {

    private static final StackWalker STACK_WALKER =
            StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private final RaspRuntimeClient client;

    public RuntimeRegistrationGuard(RaspRuntimeClient client) {
        this.client = Objects.requireNonNull(client, "client");
    }

    public Verdict checkAddFilter(String filterName, String className, String urlPattern) {
        return checkRegistration("servlet_filter", filterName + "(" + className + ")", urlPattern);
    }

    public Verdict checkAddServlet(String servletName, String className, String urlPattern) {
        return checkRegistration("servlet", servletName + "(" + className + ")", urlPattern);
    }

    public Verdict checkSpringRegisterMapping(String mappingInfo, String handlerName) {
        return checkRegistration("spring_request_mapping", handlerName, mappingInfo);
    }

    public Verdict checkAddTomcatValve(String valveClassName) {
        return checkRegistration("tomcat_valve", valveClassName, "*");
    }

    /**
     * Evaluates a dynamic web component registration.
     *
     * <p>Legitimate container initialization executes outside any HTTP request context
     * ({@code ContextHolder.isActive() == false}) and is allowed with zero overhead.
     * Any dynamic registration occurring during an active HTTP request is reported as a
     * high-confidence {@code jvm_memshell} finding and blocked.
     */
    public Verdict checkRegistration(
            String componentKind, String componentName, String urlPattern) {
        if (!ContextHolder.isActive()) {
            return Verdict.allow();
        }
        String kind = componentKind == null ? "web_component" : componentKind;
        String name = componentName == null ? "unknown" : componentName;
        String pattern = urlPattern == null ? "" : urlPattern;

        String summary =
                "Dynamic "
                        + kind
                        + " registration (`"
                        + name
                        + "`) blocked during active HTTP request";
        String evidence = kind + ":" + name + (pattern.isEmpty() ? "" : " route=" + pattern);

        Verdict verdict =
                client.reportVmDetection(
                        ContextHolder.current(),
                        "jvm.memshell.runtime_reg",
                        "jvm_memshell",
                        true,
                        summary,
                        evidence,
                        captureStackFrames(20),
                        "");
        client.enforceVerdict(verdict, summary, null);
        return verdict;
    }

    private static List<String> captureStackFrames(int limit) {
        return STACK_WALKER.walk(
                stream ->
                        stream.limit(limit)
                                .map(f -> f.getClassName() + "#" + f.getMethodName())
                                .toList());
    }
}

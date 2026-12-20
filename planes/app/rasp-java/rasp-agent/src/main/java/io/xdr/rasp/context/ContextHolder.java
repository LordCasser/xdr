package io.xdr.rasp.context;

import java.util.concurrent.Callable;

/**
 * Lock-free, Virtual-Thread-friendly request context carrier (zero {@code synchronized} blocks).
 *
 * <p>Uses a plain {@link ThreadLocal} (never {@link InheritableThreadLocal}) with explicit
 * nesting-safe {@link ScopeToken} restoration and {@code remove()} cleanup on top-level exit so
 * thread-pool workers created mid-request never inherit or leak an unrelated request scope.
 * Cross-thread and Virtual Thread propagation MUST be opt-in via {@link #wrap(Runnable)} or
 * {@link #wrap(Callable)}.
 */
public final class ContextHolder {

    private static final ThreadLocal<RequestScope> CURRENT = new ThreadLocal<>();

    private ContextHolder() {}

    /** Enters a new {@link RequestScope} and returns an {@link AutoCloseable} token that restores prior state. */
    public static ScopeToken enter(RequestScope scope) {
        RequestScope previous = CURRENT.get();
        if (scope == null) {
            CURRENT.remove();
        } else {
            CURRENT.set(scope);
        }
        return new ScopeToken(previous);
    }

    /** Returns the active {@link RequestScope}, or {@code null} outside an HTTP/RPC request. */
    public static RequestScope current() {
        return CURRENT.get();
    }

    /** Returns {@code true} when an active request scope is bound to the current thread/virtual thread. */
    public static boolean isActive() {
        RequestScope scope = CURRENT.get();
        return scope != null && scope.isPresent();
    }

    /** Clears any active {@link RequestScope} bound to the current thread. */
    public static void clear() {
        CURRENT.remove();
    }

    /** Captures the current {@link RequestScope} so pooled executors / async tasks retain correlation. */
    public static Runnable wrap(Runnable task) {
        RequestScope captured = CURRENT.get();
        if (captured == null) {
            return task;
        }
        return () -> {
            ScopeToken token = enter(captured);
            try {
                task.run();
            } finally {
                token.close();
            }
        };
    }

    /** Captures the current {@link RequestScope} for a {@link Callable}. */
    public static <T> Callable<T> wrap(Callable<T> task) {
        RequestScope captured = CURRENT.get();
        if (captured == null) {
            return task;
        }
        return () -> {
            ScopeToken token = enter(captured);
            try {
                return task.call();
            } finally {
                token.close();
            }
        };
    }

    public static final class ScopeToken implements AutoCloseable {
        private final RequestScope previous;
        private boolean closed;

        private ScopeToken(RequestScope previous) {
            this.previous = previous;
        }

        @Override
        public void close() {
            if (closed) {
                return;
            }
            closed = true;
            if (previous == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(previous);
            }
        }
    }
}

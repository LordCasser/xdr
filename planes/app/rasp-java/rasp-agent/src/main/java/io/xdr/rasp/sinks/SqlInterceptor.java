package io.xdr.rasp.sinks;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.TlvCodec.SqlDialect;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.Locale;
import java.util.Objects;

/**
 * JDBC SQL sink interceptor supporting multi-dialect detection from JDBC URLs and
 * distinguishing properly parameterized {@link PreparedStatement} templates from
 * dynamically concatenated {@link Statement} queries and tainted {@code ORDER BY} clauses.
 */
public final class SqlInterceptor {

    private final RaspRuntimeClient client;

    public SqlInterceptor(RaspRuntimeClient client) {
        this.client = Objects.requireNonNull(client, "client");
    }

    /** Detects SQL lexer dialect from a JDBC connection URL. */
    public static SqlDialect detectDialect(String jdbcUrl) {
        if (jdbcUrl == null || jdbcUrl.isBlank()) {
            return SqlDialect.ANSI;
        }
        String lower = jdbcUrl.trim().toLowerCase(Locale.ROOT);
        if (lower.startsWith("jdbc:mysql:") || lower.startsWith("jdbc:mariadb:")) {
            return SqlDialect.MYSQL;
        }
        if (lower.startsWith("jdbc:postgresql:") || lower.startsWith("jdbc:pgsql:")) {
            return SqlDialect.POSTGRES;
        }
        if (lower.startsWith("jdbc:sqlite:")) {
            return SqlDialect.SQLITE;
        }
        if (lower.startsWith("jdbc:sqlserver:") || lower.startsWith("jdbc:jtds:sqlserver:")) {
            return SqlDialect.MSSQL;
        }
        return SqlDialect.ANSI;
    }

    /** Evaluates a non-parameterized {@link Statement} SQL string. */
    public Verdict checkStatement(String jdbcUrl, String sql) {
        return checkSql(jdbcUrl, sql, false);
    }

    /** Evaluates a {@link PreparedStatement} SQL template (zero FP for bound {@code ?} params). */
    public Verdict checkPreparedStatement(String jdbcUrl, String sqlTemplate) {
        return checkSql(jdbcUrl, sqlTemplate, true);
    }

    /** Evaluates any SQL query against the native Rust lexical SQLi engine and enforces verdict. */
    public Verdict checkSql(String jdbcUrl, String sql, boolean parameterized) {
        if (sql == null || sql.isEmpty()) {
            return Verdict.allow();
        }
        SqlDialect dialect = detectDialect(jdbcUrl);
        Verdict verdict = client.evaluateSql(ContextHolder.current(), dialect, sql, parameterized);
        client.enforceVerdict(verdict, "SQL sink (" + dialect + ")", null);
        return verdict;
    }

    /**
     * Wraps a {@link Connection} with a lightweight JDK dynamic proxy that enforces
     * {@link #checkPreparedStatement} on {@code prepareStatement*} and {@link #checkStatement}
     * on {@link Statement} execution methods.
     */
    public Connection wrapConnection(Connection delegate, String jdbcUrl) {
        Objects.requireNonNull(delegate, "delegate");
        return (Connection)
                Proxy.newProxyInstance(
                        Connection.class.getClassLoader(),
                        new Class<?>[] {Connection.class},
                        (proxy, method, args) -> {
                            String name = method.getName();
                            if ("prepareStatement".equals(name)
                                    && args != null
                                    && args.length >= 1
                                    && args[0] instanceof String sqlTemplate) {
                                checkPreparedStatement(jdbcUrl, sqlTemplate);
                            }
                            Object result;
                            try {
                                result = method.invoke(delegate, args);
                            } catch (InvocationTargetException ite) {
                                throw ite.getCause();
                            }
                            if (result instanceof PreparedStatement ps) {
                                return wrapStatement(ps, PreparedStatement.class, jdbcUrl);
                            }
                            if (result instanceof Statement st) {
                                return wrapStatement(st, Statement.class, jdbcUrl);
                            }
                            return result;
                        });
    }

    private <T extends Statement> T wrapStatement(T delegate, Class<T> iface, String jdbcUrl) {
        Object wrapped =
                Proxy.newProxyInstance(
                        iface.getClassLoader(),
                        new Class<?>[] {iface},
                        (proxy, method, args) -> {
                            String name = method.getName();
                            if (args != null
                                    && args.length >= 1
                                    && args[0] instanceof String sql
                                    && ("execute".equals(name)
                                            || "executeQuery".equals(name)
                                            || "executeUpdate".equals(name)
                                            || "executeLargeUpdate".equals(name)
                                            || "addBatch".equals(name))) {
                                checkStatement(jdbcUrl, sql);
                            }
                            try {
                                return method.invoke(delegate, args);
                            } catch (InvocationTargetException ite) {
                                throw ite.getCause();
                            }
                        });
        return iface.cast(wrapped);
    }
}

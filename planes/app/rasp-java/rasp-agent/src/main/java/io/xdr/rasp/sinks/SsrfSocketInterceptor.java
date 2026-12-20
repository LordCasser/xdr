package io.xdr.rasp.sinks;

import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.ContextHolder;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URL;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Post-DNS SSRF socket interceptor checking real resolved IPv4/IPv6 addresses (including
 * loopback, RFC1918, link-local, and cloud IMDS {@code 169.254.169.254}).
 *
 * <p><strong>Canonical DNS-rebinding defense:</strong> {@link #checkConnect(InetSocketAddress)}
 * (and {@link #checkConnect(InetAddress, int)}) MUST be enforced directly at the pre-{@code connect(2)}
 * socket boundary on the already-resolved {@link InetAddress} bound inside {@link InetSocketAddress},
 * without issuing a second DNS lookup. This eliminates the TOCTOU window exploited by TTL=0 DNS
 * rebinding attacks. {@link #checkUrl(URL)} and {@link #checkUri(URI)} perform advisory pre-flight
 * DNS resolution only and are NOT a substitute for post-DNS {@link #checkConnect(InetSocketAddress)}.
 */
public final class SsrfSocketInterceptor {

    private final RaspRuntimeClient client;

    public SsrfSocketInterceptor(RaspRuntimeClient client) {
        this.client = Objects.requireNonNull(client, "client");
    }

    /**
     * Canonical pre-{@code connect(2)} post-DNS SSRF guard defending against DNS rebinding.
     *
     * <p>When {@code address} is already resolved ({@code !address.isUnresolved()}), inspects the
     * exact pinned {@link InetAddress} that will be passed to {@code connect(2)} without triggering
     * another DNS lookup or reverse PTR lookup (via {@link InetSocketAddress#getHostString()}).
     */
    public Verdict checkConnect(InetSocketAddress address) {
        if (address == null) {
            return Verdict.allow();
        }
        String host = address.getHostString();
        int port = Math.max(0, address.getPort());
        List<String> resolvedIps = new ArrayList<>(2);
        if (!address.isUnresolved() && address.getAddress() != null) {
            resolvedIps.add(address.getAddress().getHostAddress());
        } else if (host != null && !host.isEmpty()) {
            resolveAllSilent(host, resolvedIps);
        }
        return checkResolvedConnect(host, resolvedIps, port);
    }

    /**
     * Checks a post-DNS {@link InetAddress} immediately before {@code connect(2)} without invoking
     * reverse DNS or re-resolving hostnames.
     */
    public Verdict checkConnect(InetAddress address, int port) {
        if (address == null) {
            return Verdict.allow();
        }
        String ip = address.getHostAddress();
        return checkResolvedConnect(ip, Collections.singletonList(ip), Math.max(0, port));
    }

    /**
     * Advisory pre-flight check for an outbound {@link URL} via system DNS.
     *
     * <p>Callers MUST still enforce {@link #checkConnect(InetSocketAddress)} at the socket
     * {@code connect(2)} boundary to defeat TTL=0 DNS rebinding between URL validation and connect.
     */
    public Verdict checkUrl(URL url) {
        if (url == null) {
            return Verdict.allow();
        }
        String host = url.getHost();
        int port = url.getPort() > 0 ? url.getPort() : defaultPortForScheme(url.getProtocol());
        List<String> ips = new ArrayList<>(2);
        if (host != null && !host.isEmpty()) {
            resolveAllSilent(host, ips);
        }
        return checkResolvedConnect(url.toString(), ips, port);
    }

    /**
     * Advisory pre-flight check for an outbound {@link URI} via system DNS.
     *
     * <p>Callers MUST still enforce {@link #checkConnect(InetSocketAddress)} at the socket
     * {@code connect(2)} boundary to defeat TTL=0 DNS rebinding between URI validation and connect.
     */
    public Verdict checkUri(URI uri) {
        if (uri == null) {
            return Verdict.allow();
        }
        String host = uri.getHost();
        int port = uri.getPort() > 0 ? uri.getPort() : defaultPortForScheme(uri.getScheme());
        List<String> ips = new ArrayList<>(2);
        if (host != null && !host.isEmpty()) {
            resolveAllSilent(host, ips);
        }
        return checkResolvedConnect(uri.toString(), ips, port);
    }

    /** Core post-DNS SSRF evaluation hook delegating to native Rust {@code SsrfConnect}. */
    public Verdict checkResolvedConnect(String hostOrUrl, List<String> resolvedIps, int port) {
        String target = hostOrUrl == null ? "" : hostOrUrl;
        List<String> ips = resolvedIps == null ? Collections.emptyList() : resolvedIps;
        if (target.isEmpty() && ips.isEmpty()) {
            return Verdict.allow();
        }
        Verdict verdict = client.evaluateSsrf(ContextHolder.current(), target, ips, port);
        client.enforceVerdict(
                verdict, "SSRF connect (" + target + " -> " + ips + ":" + port + ")", null);
        return verdict;
    }

    private static void resolveAllSilent(String host, List<String> out) {
        try {
            InetAddress[] addrs = InetAddress.getAllByName(host);
            for (InetAddress addr : addrs) {
                String ip = addr.getHostAddress();
                if (ip != null && !ip.isEmpty() && !out.contains(ip)) {
                    out.add(ip);
                }
            }
        } catch (UnknownHostException ignored) {
            // Leave `out` empty; Rust SSRF engine still checks IP literals and cloud IMDS hostnames.
        }
    }

    private static int defaultPortForScheme(String scheme) {
        if ("https".equalsIgnoreCase(scheme)) {
            return 443;
        }
        if ("http".equalsIgnoreCase(scheme)) {
            return 80;
        }
        return 0;
    }
}

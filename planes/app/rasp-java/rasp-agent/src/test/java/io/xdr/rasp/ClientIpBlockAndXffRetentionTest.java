package io.xdr.rasp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.xdr.rasp.agent.RaspPremain;
import io.xdr.rasp.bridge.RaspRuntimeClient;
import io.xdr.rasp.bridge.Verdict;
import io.xdr.rasp.context.RequestScope;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Tests for {@code R1-CRIT-01} ({@code X-Forwarded-For} cap exemption & left-trimming),
 * {@code R1-HIGH-02} ({@code peerIp} presence & TLV tags {@code 0x0C}/{@code 0x0D}),
 * {@code RaspPremain} environment config resolution, and end-to-end JNI {@code blocked_client_cidrs}
 * enforcement.
 */
final class ClientIpBlockAndXffRetentionTest {

    @Test
    void requestScopePreservesXffRightmostHopsBeyond1KiBAnd128BAndPeerIpPresent() {
        // R1-HIGH-02: peerIp alone must mark RequestScope as present.
        RequestScope peerOnly = RequestScope.builder().peerIp("10.0.0.1").build();
        assertTrue(peerOnly.isPresent(), "RequestScope with only peerIp must be present");
        assertEquals("10.0.0.1", peerOnly.peerIp());
        assertEquals(RequestScope.CLIENT_IP_TRUST_UNTRUSTED, peerOnly.clientIpTrust());

        // R1-CRIT-01 (a): 65 dummy headers saturating MAX_SCOPE_BYTES (1 KiB) + >128 B XFF value
        // MUST NOT evict or right-truncate X-Forwarded-For.
        String longValidXff = "198.18.0.1, ".repeat(20) + "203.0.113.9, 198.51.100.7, 10.0.0.1";
        assertTrue(longValidXff.length() > 128);

        RequestScope.Builder b1 =
                RequestScope.builder()
                        .requestId("req-xff-1")
                        .peerIp("10.0.0.1")
                        .method("GET")
                        .path("/api/orders")
                        .route("/api/orders");
        for (int i = 0; i < 65; i++) {
            b1.addHeader("X-Dummy-" + i, "padding-value-" + "P".repeat(40));
        }
        b1.addHeader("X-Forwarded-For", longValidXff);
        RequestScope scope1 = b1.build();

        assertTrue(
                scope1.estimatedBytes() < RequestScope.MAX_SCOPE_BYTES,
                "General metadata must stay < 1 KiB, got " + scope1.estimatedBytes());
        List<Map.Entry<String, String>> xff1 =
                scope1.headers().stream()
                        .filter(e -> "x-forwarded-for".equalsIgnoreCase(e.getKey()))
                        .toList();
        assertEquals(1, xff1.size(), "Expected X-Forwarded-For to survive 65 dummy headers");
        assertEquals(longValidXff, xff1.get(0).getValue());

        // R1-CRIT-01 (b): Adversarial >4 KiB XFF prefix trims from the LEFT on comma boundaries,
        // preserving the rightmost trusted reverse-proxy hops.
        String adversarialXff =
                "198.18.0.1, ".repeat(450) + "203.0.113.9, 198.51.100.7, 10.0.0.1";
        assertTrue(
                adversarialXff.getBytes(StandardCharsets.UTF_8).length
                        > RequestScope.MAX_XFF_BYTES);

        RequestScope scope2 =
                RequestScope.builder()
                        .peerIp("10.0.0.1")
                        .addHeader("X-Forwarded-For", adversarialXff)
                        .build();
        List<Map.Entry<String, String>> xff2 =
                scope2.headers().stream()
                        .filter(e -> "x-forwarded-for".equalsIgnoreCase(e.getKey()))
                        .toList();
        assertEquals(1, xff2.size());
        String retained = xff2.get(0).getValue();
        assertTrue(
                retained.getBytes(StandardCharsets.UTF_8).length <= RequestScope.MAX_XFF_BYTES,
                "Retained XFF must fit within 4 KiB");
        assertTrue(
                retained.endsWith("203.0.113.9, 198.51.100.7, 10.0.0.1"),
                "Rightmost hops must be preserved after left-trimming, got: " + retained);
        assertTrue(
                retained.startsWith("198.18.0.1,"),
                "Left-trimming must align on a clean comma boundary, got prefix: "
                        + retained.substring(0, Math.min(32, retained.length())));

        // R1-CRIT-01 (c): >16 separate X-Forwarded-For headers keeps the rightmost 16 in wire order.
        RequestScope.Builder b3 = RequestScope.builder().peerIp("10.0.0.1");
        for (int i = 0; i < 20; i++) {
            b3.addHeader("X-Forwarded-For", "198.18.0." + i);
        }
        RequestScope scope3 = b3.build();
        List<Map.Entry<String, String>> xff3 =
                scope3.headers().stream()
                        .filter(e -> "x-forwarded-for".equalsIgnoreCase(e.getKey()))
                        .toList();
        assertEquals(RequestScope.MAX_XFF_HEADERS, xff3.size());
        assertEquals("198.18.0.4", xff3.get(0).getValue());
        assertEquals("198.18.0.19", xff3.get(15).getValue());
    }

    @Test
    void jniCheckEntryClientIpBlockTrustedProxyUnconfiguredDegradeAndObserveOnly() {
        String blockPolicy =
                "{\\\"version\\\":1,\\\"mode\\\":\\\"compatible\\\","
                        + "\\\"blocked_client_cidrs\\\":[\\\"198.51.100.0/24\\\"]}";
        String observePolicy =
                "{\\\"version\\\":1,\\\"mode\\\":\\\"observe_only\\\","
                        + "\\\"blocked_client_cidrs\\\":[\\\"198.51.100.0/24\\\"]}";

        // 1. Trusted proxy configured + 65 dummy headers + >128 B XFF -> BLOCK_REQUEST (403).
        String trustedCfg =
                "{\"agent_id\":\"jvm-ipblock-trusted\",\"runtime_kind\":\"jvm\","
                        + "\"service_name\":\"orders-api\","
                        + "\"trusted_proxies\":\"10.0.0.0/8\","
                        + "\"allow_unsigned_local_policy\":true,"
                        + "\"initial_policy_json\":\""
                        + blockPolicy
                        + "\"}";
        try (RaspRuntimeClient client = RaspRuntimeClient.create(trustedCfg)) {
            RequestScope.Builder sb =
                    RequestScope.builder()
                            .requestId("req-jni-block-1")
                            .peerIp("10.0.0.1")
                            .method("GET")
                            .path("/api/orders")
                            .route("/api/orders");
            for (int i = 0; i < 65; i++) {
                sb.addHeader("X-Dummy-" + i, "padding-" + i);
            }
            sb.addHeader(
                    "X-Forwarded-For",
                    "198.18.0.1, ".repeat(20) + "203.0.113.9, 198.51.100.7, 10.0.0.1");

            Verdict v = client.checkEntry(sb.build());
            assertEquals(Verdict.Action.BLOCK_REQUEST, v.action());
            assertTrue(v.shouldBlock());
            assertEquals(403, v.httpStatus());
            assertEquals("appsec.client_ip_blocked", v.ruleId());
            assertEquals("IOA-APP-IPBLOCK-001", v.ioaId());
            assertEquals(Verdict.OCSF_CLASS_ENTRY_PATCH, v.classUid());

            String jsonl = client.popEventsJsonl(16);
            assertTrue(jsonl.contains("\"class_uid\":6003"), jsonl);
            assertTrue(jsonl.contains("\"blocked\":true"), jsonl);
            assertTrue(jsonl.contains("\"rule_id\":\"appsec.client_ip_blocked\""), jsonl);
            assertTrue(jsonl.contains("\"sink_category\":\"client_ip_blocklist\""), jsonl);

            // Adversarial >4 KiB XFF prefix still blocks rightmost hop 198.51.100.8.
            RequestScope hugeScope =
                    RequestScope.builder()
                            .peerIp("10.0.0.1")
                            .addHeader(
                                    "X-Forwarded-For",
                                    "198.18.0.1, ".repeat(450)
                                            + "203.0.113.9, 198.51.100.8, 10.0.0.1")
                            .build();
            Verdict vHuge = client.checkEntry(hugeScope);
            assertEquals(Verdict.Action.BLOCK_REQUEST, vHuge.action());
            assertEquals(403, vHuge.httpStatus());
            assertEquals("appsec.client_ip_blocked", vHuge.ruleId());

            // Explicit clientIpTrust=DirectSocket via TAG_CLIENT_IP_TRUST (0x0D) blocks directly.
            RequestScope directTrustScope =
                    RequestScope.builder()
                            .clientIp("198.51.100.99")
                            .clientIpTrust(RequestScope.CLIENT_IP_TRUST_DIRECT_SOCKET)
                            .method("GET")
                            .route("/direct")
                            .build();
            Verdict vDirect = client.checkEntry(directTrustScope);
            assertEquals(Verdict.Action.BLOCK_REQUEST, vDirect.action());
            assertEquals(403, vDirect.httpStatus());
            assertEquals("appsec.client_ip_blocked", vDirect.ruleId());
        }

        // 2. Unconfigured private proxy peerIp("10.0.0.5") + forged XFF -> ALLOW + degraded health.
        String noProxyCfg =
                "{\"agent_id\":\"jvm-ipblock-noproxy\",\"runtime_kind\":\"jvm\","
                        + "\"service_name\":\"orders-api\","
                        + "\"allow_unsigned_local_policy\":true,"
                        + "\"initial_policy_json\":\""
                        + blockPolicy
                        + "\"}";
        try (RaspRuntimeClient client = RaspRuntimeClient.create(noProxyCfg)) {
            // Public peer + forged XFF -> ALLOW, health remains active with no degradeReason.
            RequestScope pubScope =
                    RequestScope.builder()
                            .peerIp("192.0.2.1")
                            .addHeader("X-Forwarded-For", "198.51.100.7")
                            .build();
            assertEquals(Verdict.Action.ALLOW, client.checkEntry(pubScope).action());
            String pubHealth = client.healthJson();
            assertTrue(pubHealth.contains("\"healthState\":\"active\""), pubHealth);
            assertFalse(pubHealth.contains("degradeReason"), pubHealth);

            // Private peer + forged XFF -> ALLOW, health reports untrusted_xff_proxy_unconfigured.
            RequestScope privScope =
                    RequestScope.builder()
                            .peerIp("10.0.0.5")
                            .addHeader("X-Forwarded-For", "198.51.100.7")
                            .build();
            Verdict vPriv = client.checkEntry(privScope);
            assertEquals(Verdict.Action.ALLOW, vPriv.action());
            assertFalse(vPriv.shouldBlock());

            String privHealth = client.healthJson();
            assertTrue(privHealth.contains("\"healthState\":\"degraded\""), privHealth);
            assertTrue(
                    privHealth.contains("\"degradeReason\":\"untrusted_xff_proxy_unconfigured\""),
                    privHealth);
        }

        // 3. observe_only mode -> AUDIT_WOULD_BLOCK (not blocking) + OCSF 6003 would_block event.
        String observeCfg =
                "{\"agent_id\":\"jvm-ipblock-obs\",\"runtime_kind\":\"jvm\","
                        + "\"service_name\":\"orders-api\","
                        + "\"trusted_proxies\":\"10.0.0.0/8\","
                        + "\"allow_unsigned_local_policy\":true,"
                        + "\"initial_policy_json\":\""
                        + observePolicy
                        + "\"}";
        try (RaspRuntimeClient client = RaspRuntimeClient.create(observeCfg)) {
            RequestScope obsScope =
                    RequestScope.builder()
                            .peerIp("10.0.0.1")
                            .addHeader("X-Forwarded-For", "198.51.100.7")
                            .build();
            Verdict vObs = client.checkEntry(obsScope);
            assertEquals(Verdict.Action.AUDIT_WOULD_BLOCK, vObs.action());
            assertFalse(vObs.shouldBlock());

            String jsonl = client.popEventsJsonl(16);
            assertTrue(jsonl.contains("\"class_uid\":6003"), jsonl);
            assertTrue(jsonl.contains("\"blocked\":false"), jsonl);
            assertTrue(jsonl.contains("\"enforcement_action\":\"would_block\""), jsonl);
            assertTrue(jsonl.contains("\"sink_category\":\"client_ip_blocklist\""), jsonl);
        }
    }

    @Test
    void premainResolveConfigJsonReadsEnvAndEscapesJson() {
        // Default fallback when neither config arg nor env vars are set.
        assertEquals(
                "{\"runtime_kind\":\"jvm\",\"service_name\":\"xdr-rasp-java\"}",
                RaspPremain.resolveConfigJson(Map.of(), Map.of()));

        // Env vars populate service_name, trusted_proxies, and labels.group with valid JSON.
        String envCfg =
                RaspPremain.resolveConfigJson(
                        Map.of(),
                        Map.of(
                                "XDR_SERVICE_NAME", "billing-api",
                                "XDR_TRUSTED_PROXIES", "10.0.0.0/8,192.0.2.0/24",
                                "XDR_GROUP", "canary-eu"));
        assertEquals(
                "{\"runtime_kind\":\"jvm\",\"service_name\":\"billing-api\","
                        + "\"trusted_proxies\":\"10.0.0.0/8,192.0.2.0/24\","
                        + "\"labels\":{\"group\":\"canary-eu\"}}",
                envCfg);

        // Verify the generated JSON initializes the live JNI RaspRuntimeClient cleanly.
        try (RaspRuntimeClient client = RaspRuntimeClient.create(envCfg)) {
            String health = client.healthJson();
            assertTrue(health.contains("\"serviceName\":\"billing-api\""), health);
            assertTrue(health.contains("\"healthState\":\"active\""), health);
        }

        // Verify JSON escaping handles quotes, backslashes, and control characters safely.
        String escapedCfg =
                RaspPremain.resolveConfigJson(
                        Map.of(),
                        Map.of(
                                "XDR_SERVICE_NAME", "svc\"a\\b",
                                "XDR_GROUP", "grp\n\"1"));
        assertEquals(
                "{\"runtime_kind\":\"jvm\",\"service_name\":\"svc\\\"a\\\\b\","
                        + "\"labels\":{\"group\":\"grp\\n\\\"1\"}}",
                escapedCfg);

        // Explicit config arg and XDR_RASP_CONFIG_JSON retain highest precedence.
        assertEquals(
                "{\"service_name\":\"from-arg\"}",
                RaspPremain.resolveConfigJson(
                        Map.of("config", "{\"service_name\":\"from-arg\"}"),
                        Map.of("XDR_RASP_CONFIG_JSON", "{\"service_name\":\"from-env\"}")));
        assertEquals(
                "{\"service_name\":\"from-env\"}",
                RaspPremain.resolveConfigJson(
                        Map.of(),
                        Map.of("XDR_RASP_CONFIG_JSON", "{\"service_name\":\"from-env\"}")));
    }

    @Test
    void failClosedXffLeftTruncationDropsUnalignedOlderHeaderAndEmitsSentinel() {
        // 1. R2B-HIGH-02: Multi-header XFF where newer header consumes 4086 bytes (remaining = 10)
        //    and older header is "1.2.3.4, 198.51.100.7" MUST drop the older header cleanly
        //    (NEVER slice mid-IP to "8.51.100.7"!).
        String newer4086 = "10.0.0.1," + " ".repeat(4069) + "10.0.0.1";
        assertEquals(4086, newer4086.getBytes(StandardCharsets.UTF_8).length);

        RequestScope multiScope =
                RequestScope.builder()
                        .peerIp("10.0.0.5")
                        .method("GET")
                        .path("/api/orders")
                        .addHeader("X-Forwarded-For", "1.2.3.4, 198.51.100.7")
                        .addHeader("X-Forwarded-For", newer4086)
                        .build();
        List<Map.Entry<String, String>> multiXff =
                multiScope.headers().stream()
                        .filter(e -> "x-forwarded-for".equalsIgnoreCase(e.getKey()))
                        .toList();
        assertEquals(1, multiXff.size(), "Expected unaligned older XFF header to be dropped");
        assertEquals(newer4086, multiXff.get(0).getValue());
        assertFalse(
                multiXff.get(0).getValue().contains("8.51.100.7"),
                "Older XFF header must never be sliced mid-IP");

        String blockSlicedIpPolicy =
                "{\\\"version\\\":1,\\\"mode\\\":\\\"compatible\\\","
                        + "\\\"sinks\\\":{\\\"virtual_patches\\\":false},"
                        + "\\\"blocked_client_cidrs\\\":[\\\"8.51.100.0/24\\\"]}";
        String trustedSlicedCfg =
                "{\"agent_id\":\"jvm-r2b-high02\",\"runtime_kind\":\"jvm\","
                        + "\"service_name\":\"orders-api\","
                        + "\"trusted_proxies\":\"10.0.0.0/8\","
                        + "\"allow_unsigned_local_policy\":true,"
                        + "\"initial_policy_json\":\""
                        + blockSlicedIpPolicy
                        + "\"}";
        try (RaspRuntimeClient client = RaspRuntimeClient.create(trustedSlicedCfg)) {
            Verdict vMulti = client.checkEntry(multiScope);
            assertEquals(Verdict.Action.ALLOW, vMulti.action());
            assertFalse(vMulti.shouldBlock());
        }

        // 2. R2B-MED-01: Single-header "198.51.100.7," + " "*4096, oversized trailing comma,
        //    and "garbage" + " "*4085 + "203.0.113.1" MUST fail closed to Untrusted.
        String trailingCommaSpaces = "198.51.100.7," + " ".repeat(4096);
        String oversizedTrailingComma =
                "198.18.0.1, ".repeat(500) + "198.51.100.7," + " ".repeat(4096);
        String malformedPrefix = "garbage" + " ".repeat(4085) + "203.0.113.1";

        RequestScope tcScope =
                RequestScope.builder()
                        .peerIp("10.0.0.5")
                        .addHeader("X-Forwarded-For", trailingCommaSpaces)
                        .build();
        assertEquals("198.51.100.7,", tcScope.headers().get(0).getValue());

        RequestScope otcScope =
                RequestScope.builder()
                        .peerIp("10.0.0.5")
                        .addHeader("X-Forwarded-For", oversizedTrailingComma)
                        .build();
        assertEquals(RequestScope.XFF_TRUNCATED_SENTINEL, otcScope.headers().get(0).getValue());

        RequestScope mpScope =
                RequestScope.builder()
                        .peerIp("10.0.0.5")
                        .addHeader("X-Forwarded-For", malformedPrefix)
                        .build();
        assertEquals(RequestScope.XFF_TRUNCATED_SENTINEL, mpScope.headers().get(0).getValue());

        // Block 10.0.0.0/8, 198.51.100.0/24, and 203.0.113.0/24 so collapsing to DirectSocket,
        // stripping trailing comma, or fabricating 203.0.113.1 as TrustedProxy would trigger 403!
        String allBlockedPolicy =
                "{\\\"version\\\":1,\\\"mode\\\":\\\"compatible\\\","
                        + "\\\"sinks\\\":{\\\"virtual_patches\\\":false},"
                        + "\\\"blocked_client_cidrs\\\":"
                        + "[\\\"10.0.0.0/8\\\",\\\"198.51.100.0/24\\\",\\\"203.0.113.0/24\\\"]}";

        List<Map.Entry<String, RequestScope>> cases =
                List.of(
                        Map.entry("trailing_comma_spaces", tcScope),
                        Map.entry("oversized_trailing_comma", otcScope),
                        Map.entry("malformed_prefix_ip", mpScope));

        for (Map.Entry<String, RequestScope> tc : cases) {
            String unconfCfg =
                    "{\"agent_id\":\"jvm-r2b-unconf-"
                            + tc.getKey()
                            + "\",\"runtime_kind\":\"jvm\","
                            + "\"service_name\":\"orders-api\","
                            + "\"allow_unsigned_local_policy\":true,"
                            + "\"initial_policy_json\":\""
                            + allBlockedPolicy
                            + "\"}";
            try (RaspRuntimeClient client = RaspRuntimeClient.create(unconfCfg)) {
                Verdict v = client.checkEntry(tc.getValue());
                assertEquals(
                        Verdict.Action.ALLOW,
                        v.action(),
                        tc.getKey() + " without trusted_proxies must fail closed to Untrusted");
                assertFalse(v.shouldBlock());
                String health = client.healthJson();
                assertTrue(health.contains("\"healthState\":\"degraded\""), tc.getKey() + ": " + health);
                assertTrue(
                        health.contains("\"degradeReason\":\"untrusted_xff_proxy_unconfigured\""),
                        tc.getKey() + ": " + health);
            }

            String trustedCfg =
                    "{\"agent_id\":\"jvm-r2b-trusted-"
                            + tc.getKey()
                            + "\",\"runtime_kind\":\"jvm\","
                            + "\"service_name\":\"orders-api\","
                            + "\"trusted_proxies\":\"10.0.0.0/8\","
                            + "\"allow_unsigned_local_policy\":true,"
                            + "\"initial_policy_json\":\""
                            + allBlockedPolicy
                            + "\"}";
            try (RaspRuntimeClient client = RaspRuntimeClient.create(trustedCfg)) {
                Verdict v = client.checkEntry(tc.getValue());
                assertEquals(
                        Verdict.Action.ALLOW,
                        v.action(),
                        tc.getKey() + " with trusted_proxies must fail closed to Untrusted");
                assertFalse(v.shouldBlock());
            }
        }
    }
}

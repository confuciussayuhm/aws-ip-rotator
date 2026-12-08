package burp;

import burp.api.montoya.persistence.PersistedObject;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import static org.junit.jupiter.api.Assertions.*;

class GatewayProbeTest {
    private static final String EAST = "https://abc123defg.execute-api.us-east-1.amazonaws.com/v1";
    private static final String WEST = "https://xyz789hijk.execute-api.eu-west-1.amazonaws.com/v1/";

    private final Map<String, String> sent = new ConcurrentHashMap<>();
    private final Map<String, List<GatewayProbe.Header>> sentHeaders = new ConcurrentHashMap<>();
    private final Map<String, GatewayProbe.Reply> replies = new ConcurrentHashMap<>();

    private final GatewayProbe.Sender fake = (url, method, headers, timeout) -> {
        sent.put(url, method + " " + timeout.toSeconds());
        sentHeaders.put(url, headers);
        for (var e : replies.entrySet()) if (url.startsWith(e.getKey())) return e.getValue();
        return null;
    };

    private static JsonArray results(String json) {
        return JsonParser.parseString(json).getAsJsonObject().getAsJsonArray("results");
    }

    private static JsonObject result(String json, int i) {
        return results(json).get(i).getAsJsonObject();
    }

    @Test void buildsTheRequestLikeTheRotatorHandler() {
        assertEquals(EAST + "/", GatewayConfig.underStage(EAST, "/"));
        assertEquals(EAST + "/api/x?a=1&b=%20", GatewayConfig.underStage(EAST, "/api/x?a=1&b=%20"));
        assertEquals(WEST + "health", GatewayConfig.underStage(WEST, "/health"));
    }

    @Test void reportsWhoAnsweredForEachGatewayInOrder() {
        replies.put(EAST, new GatewayProbe.Reply(200, null, "text/html; charset=utf-8", 5000, "<html>" + "x".repeat(400)));
        replies.put(WEST, new GatewayProbe.Reply(403, "ForbiddenException:http://internal.amazon.com/coral/x", "application/json",
                23, "{\"message\":\"Forbidden\"}"));
        String json = new GatewayProbe(fake).run(null, GatewayProbe.parse(new String[]{EAST, WEST}), "GET", "/status?q=1", 7);

        JsonObject top = JsonParser.parseString(json).getAsJsonObject();
        assertFalse(top.has("domain"));
        assertEquals("GET", top.get("method").getAsString());
        assertEquals("/status?q=1", top.get("path").getAsString());

        JsonObject east = result(json, 0);
        assertEquals(EAST, east.get("gatewayUrl").getAsString());
        assertEquals("us-east-1", east.get("region").getAsString());
        assertEquals("abc123defg", east.get("apiId").getAsString());
        assertEquals("RESPONDED", east.get("status").getAsString());
        assertEquals(200, east.get("httpStatus").getAsInt());
        assertEquals(5000, east.get("bodyLength").getAsInt());
        assertEquals(GatewayProbe.PREVIEW_CHARS, east.get("bodyPreview").getAsString().length());
        assertFalse(east.has("awsError") || east.has("error"));
        assertTrue(east.get("elapsedMs").getAsLong() >= 0);

        JsonObject west = result(json, 1);
        assertEquals("AWS_ERROR", west.get("status").getAsString());
        assertEquals("ForbiddenException", west.get("awsError").getAsString());
        assertEquals("eu-west-1", west.get("region").getAsString());
        assertEquals(403, west.get("httpStatus").getAsInt());

        assertEquals("GET 7", sent.get(EAST + "/status?q=1"));
        assertEquals("GET 7", sent.get(WEST + "status?q=1"));
    }

    @Test void separatesNoResponseTimeoutsAndSendFailures() {
        var probe = new GatewayProbe((url, method, headers, timeout) -> {
            if (url.startsWith(EAST)) throw new IllegalStateException("socket detail that must not leak");
            return null;
        });
        String json = probe.run(null, GatewayProbe.parse(new String[]{EAST, WEST}), "HEAD", "/", 1);
        JsonObject east = result(json, 0), west = result(json, 1);
        assertEquals("NO_RESPONSE", east.get("status").getAsString());
        assertEquals("SendFailed", east.get("error").getAsString());
        assertFalse(json.contains("socket detail"));
        assertEquals("NO_RESPONSE", west.get("status").getAsString());
        assertEquals("NoResponse", west.get("error").getAsString());
        assertFalse(west.has("httpStatus") || west.has("bodyPreview") || west.has("contentType"));
    }

    @Test void aHungGatewayIsReportedAsTimeoutWithoutHoldingTheOthers() {
        var release = new CountDownLatch(1);
        var probe = new GatewayProbe((url, method, headers, timeout) -> {
            if (url.startsWith(EAST)) { release.await(30, TimeUnit.SECONDS); return null; }
            return new GatewayProbe.Reply(204, null, null, 0, "");
        }, Duration.ofMillis(200));
        long started = System.nanoTime();
        String json = probe.run(null, GatewayProbe.parse(new String[]{EAST, WEST}), "GET", "/", 1);
        release.countDown();
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 5000);
        assertEquals("Timeout", result(json, 0).get("error").getAsString());
        assertEquals("RESPONDED", result(json, 1).get("status").getAsString());
        assertFalse(result(json, 1).has("bodyPreview"));
    }

    @Test void sendsToEveryGatewayAtOnce() {
        var all = new CountDownLatch(2);
        var probe = new GatewayProbe((url, method, headers, timeout) -> {
            all.countDown();
            assertTrue(all.await(5, TimeUnit.SECONDS), "requests ran one after another");
            return new GatewayProbe.Reply(200, null, null, 0, "");
        });
        String json = probe.run(null, GatewayProbe.parse(new String[]{EAST, WEST}), "GET", "/", 10);
        assertEquals("RESPONDED", result(json, 0).get("status").getAsString());
        assertEquals("RESPONDED", result(json, 1).get("status").getAsString());
    }

    @Test void anErrorTypeOnARelayedResponseIsTheTargetsNotTheGateways() {
        replies.put(EAST, new GatewayProbe.Reply(403, "MissingAuthenticationTokenException", "application/json", 42,
                "{\"message\":\"Missing Authentication Token\"}", true));
        replies.put(WEST, new GatewayProbe.Reply(403, "MissingAuthenticationTokenException", "application/json", 42,
                "{\"message\":\"Missing Authentication Token\"}", false));
        String json = new GatewayProbe(fake).run(null, GatewayProbe.parse(new String[]{EAST, WEST}), "GET", "/", 5);

        JsonObject relayed = result(json, 0);
        assertEquals("RESPONDED", relayed.get("status").getAsString());
        assertEquals(403, relayed.get("httpStatus").getAsInt());
        assertEquals("MissingAuthenticationTokenException", relayed.get("targetAwsError").getAsString());
        assertFalse(relayed.has("awsError"));

        JsonObject own = result(json, 1);
        assertEquals("AWS_ERROR", own.get("status").getAsString());
        assertEquals("MissingAuthenticationTokenException", own.get("awsError").getAsString());
        assertFalse(own.has("targetAwsError"));

        replies.put(EAST, new GatewayProbe.Reply(200, null, null, 0, "", true));
        JsonObject plain = result(new GatewayProbe(fake).run(null, GatewayProbe.parse(new String[]{EAST}), "GET", "/", 5), 0);
        assertEquals("RESPONDED", plain.get("status").getAsString());
        assertFalse(plain.has("awsError") || plain.has("targetAwsError"));
    }

    @Test void customHeadersGoOnEveryRequestAndOnlyTheirNamesAreEchoed() {
        replies.put(EAST, new GatewayProbe.Reply(200, null, null, 0, ""));
        replies.put(WEST, new GatewayProbe.Reply(200, null, null, 0, ""));
        var headers = GatewayProbe.parseHeaders(new String[]{"Cookie: session=secret-value", "X-Trace:  a b ", "user-agent:probe/1"});
        assertEquals(List.of(new GatewayProbe.Header("Cookie", "session=secret-value"), new GatewayProbe.Header("X-Trace", "a b"),
                new GatewayProbe.Header("user-agent", "probe/1")), headers);

        String json = new GatewayProbe(fake).run(null, GatewayProbe.parse(new String[]{EAST, WEST}), "GET", "/", headers, 5);
        assertEquals(headers, sentHeaders.get(EAST + "/"));
        assertEquals(headers, sentHeaders.get(WEST));
        JsonArray names = JsonParser.parseString(json).getAsJsonObject().getAsJsonArray("headerNames");
        assertEquals("[\"Cookie\",\"X-Trace\",\"user-agent\"]", names.toString());
        assertFalse(json.contains("secret-value"), "header values are not echoed");

        String none = new GatewayProbe(fake).run(null, GatewayProbe.parse(new String[]{EAST}), "GET", "/", 5);
        assertFalse(JsonParser.parseString(none).getAsJsonObject().has("headerNames"));
        assertEquals(List.of(), sentHeaders.get(EAST + "/"));
        assertEquals(List.of(), GatewayProbe.parseHeaders(null));
        assertEquals(List.of(), GatewayProbe.parseHeaders(new String[0]));
    }

    @Test void rejectsHeadersThatCouldBreakTheRequest() {
        var tooMany = new String[GatewayProbe.MAX_HEADERS + 1];
        for (int i = 0; i < tooMany.length; i++) tooMany[i] = "X-H" + i + ": v";
        var bad = new ArrayList<String[]>();
        bad.add(tooMany);
        for (String line : new String[]{"Host: other.example", "host:x", "Content-Length: 5", "Transfer-Encoding: chunked",
                "Connection: close", "Expect: 100-continue", "NoColon", ": value", "Bad Name: v", "X-Evil: a\r\nHost: b",
                "X-Bin: caf\u00e9", "X-Long: " + "a".repeat(GatewayProbe.MAX_HEADER_VALUE + 1), null}) {
            bad.add(new String[]{line});
        }
        bad.add(new String[]{"X-Dup: 1", "x-dup: 2"});
        for (String[] lines : bad) {
            var e = assertThrows(IllegalArgumentException.class, () -> GatewayProbe.parseHeaders(lines), String.valueOf(lines[0]));
            assertEquals(GatewayProbe.HEADERS, e.getMessage());
        }
        assertEquals("a:b", GatewayProbe.parseHeaders(new String[]{"X-Colon: a:b"}).get(0).value());
        assertEquals("", GatewayProbe.parseHeaders(new String[]{"X-Empty:"}).get(0).value());
    }

    @Test void awsErrorTypesAreReducedToTheirCode() {
        assertEquals("MissingAuthenticationTokenException", GatewayProbe.awsError("MissingAuthenticationTokenException"));
        assertEquals("AwsError", GatewayProbe.awsError("<script>"));
        assertNull(GatewayProbe.awsError(" "));
        assertNull(GatewayProbe.awsError(null));
    }

    @Test void previewsAreClippedAndHaveNoControlCharacters() {
        replies.put(EAST, new GatewayProbe.Reply(200, null, "text/plain\u0000", 3, "a\u0001b\nc" + "😀".repeat(150)));
        JsonObject east = result(new GatewayProbe(fake).run(null, GatewayProbe.parse(new String[]{EAST}), "GET", "/", 5), 0);
        String preview = east.get("bodyPreview").getAsString();
        assertTrue(preview.startsWith("a b\nc"));
        assertTrue(preview.length() <= GatewayProbe.PREVIEW_CHARS);
        assertFalse(Character.isHighSurrogate(preview.charAt(preview.length() - 1)));
        assertEquals("text/plain ", east.get("contentType").getAsString());
    }

    @Test void rejectsAnythingButApiGatewayStageUrlsAndValidInputs() {
        for (String bad : new String[]{"https://example.com/v1", "http://abc.execute-api.us-east-1.amazonaws.com/v1",
                "https://abc.execute-api.us-east-1.amazonaws.com/", "https://abc.execute-api.us-east-1.amazonaws.com/v1/x",
                "https://user@abc.execute-api.us-east-1.amazonaws.com/v1", "https://abc.execute-api.us-east-1.amazonaws.com.evil/v1"}) {
            var e = assertThrows(IllegalArgumentException.class, () -> GatewayProbe.parse(new String[]{bad}), bad);
            assertEquals(GatewayProbe.GATEWAY_URLS, e.getMessage());
        }
        assertEquals(GatewayProbe.GATEWAY_URLS,
                assertThrows(IllegalArgumentException.class, () -> GatewayProbe.parse(new String[]{EAST, EAST})).getMessage());
        assertEquals(GatewayProbe.SELECTION, assertThrows(IllegalArgumentException.class, () -> GatewayProbe.parse(new String[0])).getMessage());
        assertEquals(GatewayProbe.SELECTION, assertThrows(IllegalArgumentException.class, () -> GatewayProbe.parse(new String[33])).getMessage());
        assertEquals("cn-north-1", GatewayProbe.parse(new String[]{"https://abc.execute-api.cn-north-1.amazonaws.com.cn/prod/"}).get(0).region());

        var probe = new GatewayProbe(fake);
        var one = GatewayProbe.parse(new String[]{EAST});
        assertEquals(GatewayProbe.METHOD, assertThrows(IllegalArgumentException.class, () -> probe.run(null, one, "POST", "/", 5)).getMessage());
        assertEquals(GatewayProbe.METHOD, assertThrows(IllegalArgumentException.class, () -> probe.run(null, one, "get", "/", 5)).getMessage());
        for (String path : new String[]{"", "x", "/a b", "/a#frag", "/a\r\nHost: x", "/" + "a".repeat(2048)}) {
            assertEquals(GatewayProbe.PATH, assertThrows(IllegalArgumentException.class, () -> probe.run(null, one, "GET", path, 5)).getMessage(), path);
        }
        assertEquals(GatewayProbe.TIMEOUT, assertThrows(IllegalArgumentException.class, () -> probe.run(null, one, "GET", "/", 0)).getMessage());
        assertEquals(GatewayProbe.TIMEOUT, assertThrows(IllegalArgumentException.class, () -> probe.run(null, one, "GET", "/", 21)).getMessage());
        assertTrue(sent.isEmpty());
    }

    @Test void mappingGatewaysAreTestedInMappingOrderWithTheirRegions() {
        var configs = new ArrayList<GatewayConfig>();
        configs.add(new GatewayConfig(WEST, "eu-west-1"));
        configs.add(new GatewayConfig("https://custom.example/gw", ""));
        configs.add(new GatewayConfig(WEST, "eu-west-1"));
        var gateways = GatewayProbe.fromMapping(configs);
        assertEquals(List.of(WEST, "https://custom.example/gw"), gateways.stream().map(GatewayProbe.Gateway::url).toList());

        replies.put("https://custom.example/gw", new GatewayProbe.Reply(200, null, null, 0, ""));
        String json = new GatewayProbe(fake).run("target.example", gateways, "GET", "/", 5);
        assertEquals("target.example", JsonParser.parseString(json).getAsJsonObject().get("domain").getAsString());
        JsonObject custom = result(json, 1);
        assertFalse(custom.has("region") || custom.has("apiId"));
        assertEquals("https://custom.example/gw/", sent.keySet().stream().filter(u -> u.startsWith("https://custom")).findFirst().orElseThrow());

        assertEquals(GatewayProbe.NO_GATEWAYS, assertThrows(IllegalStateException.class, () -> GatewayProbe.fromMapping(List.of())).getMessage());
        var many = new ArrayList<GatewayConfig>();
        for (int i = 0; i < 33; i++) many.add(new GatewayConfig("https://g" + i + ".execute-api.us-east-1.amazonaws.com/v1", "us-east-1"));
        assertEquals(GatewayProbe.TOO_MANY, assertThrows(IllegalStateException.class, () -> GatewayProbe.fromMapping(many)).getMessage());
    }

    @Test void bridgeNeedsMappingAccessForADomainAndAdministrationForUrls() {
        var bridge = new GatewayAdministration();
        var domains = new MappingStore();
        domains.addGateway("target.example", new GatewayConfig(EAST, "us-east-1"));
        var domain = domains.find("target.example");
        replies.put(EAST, new GatewayProbe.Reply(200, null, null, 0, ""));

        var unavailable = assertThrows(IllegalStateException.class, () -> bridge.testGateways("target.example", new String[0], "GET", "/", new String[0], 5));
        assertEquals("Gateway testing is unavailable in this Burp session.", unavailable.getMessage());
        bridge.setProbe(new GatewayProbe(fake));

        assertEquals(GatewayProbe.SELECTION,
                assertThrows(IllegalArgumentException.class, () -> bridge.testGateways("", new String[0], "GET", "/", new String[0], 5)).getMessage());
        assertEquals(GatewayProbe.SELECTION,
                assertThrows(IllegalArgumentException.class, () -> bridge.testGateways("target.example", new String[]{EAST}, "GET", "/", new String[0], 5)).getMessage());

        assertEquals("Enable mapping access in the rotator Domain Mappings tab.",
                assertThrows(IllegalStateException.class, () -> bridge.testGateways("target.example", new String[0], "GET", "/", new String[0], 5)).getMessage());
        assertEquals("Connect to AWS and enable MCP administration in the rotator's AWS Configuration tab.",
                assertThrows(IllegalStateException.class, () -> bridge.testGateways("", new String[]{EAST}, "GET", "/", new String[0], 5)).getMessage());
        assertTrue(sent.isEmpty());

        var table = new MappingTableModel(domains, (d, enabled) -> {});
        bridge.setMappingAccess(new MappingAccess(domains, () -> false, table));
        String byDomain = bridge.testGateways("target.example", new String[0], "GET", "/", new String[0], 5);
        assertEquals("RESPONDED", result(byDomain, 0).get("status").getAsString());
        String byDomainInAnotherCase = bridge.testGateways("TARGET.example", new String[0], "GET", "/", new String[0], 5);
        assertEquals("RESPONDED", result(byDomainInAnotherCase, 0).get("status").getAsString());
        assertEquals("Domain mapping not found. Refresh the mapping list.",
                assertThrows(IllegalStateException.class, () -> bridge.testGateways("other.example", new String[0], "GET", "/", new String[0], 5)).getMessage());

        assertEquals(GatewayProbe.HEADERS, assertThrows(IllegalArgumentException.class,
                () -> bridge.testGateways("target.example", new String[0], "GET", "/", new String[]{"Host: x"}, 5)).getMessage());
        String withHeader = bridge.testGateways("target.example", new String[0], "GET", "/", new String[]{"Cookie: a=b"}, 5);
        assertEquals("[\"Cookie\"]", JsonParser.parseString(withHeader).getAsJsonObject().getAsJsonArray("headerNames").toString());
        assertEquals(List.of(new GatewayProbe.Header("Cookie", "a=b")), sentHeaders.get(EAST + "/"));

        bridge.enable(null, null, null);
        String byUrl = bridge.testGateways("", new String[]{EAST}, "GET", "/", new String[0], 5);
        assertEquals("abc123defg", result(byUrl, 0).get("apiId").getAsString());
        assertFalse(domain.isEffective(false), "testing never changes routing state");
        assertTrue(domain.isEnabled());
    }
}

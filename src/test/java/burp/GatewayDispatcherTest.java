package burp;

import org.junit.jupiter.api.Test;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import static org.junit.jupiter.api.Assertions.*;

class GatewayDispatcherTest {
    private static final String DOMAIN = "shop.example.com";
    private static final String EAST = "https://abc123defg.execute-api.us-east-1.amazonaws.com/v1";
    private static final String EAST_HOST = "abc123defg.execute-api.us-east-1.amazonaws.com";
    private static final String WEST = "https://xyz789hijk.execute-api.eu-west-1.amazonaws.com/v1/";

    record Settings(boolean enabled, Map<String, DomainConfig> mappings, boolean preserveOriginalHost)
            implements GatewayDispatcher.Settings {}

    private final List<GatewayDispatcher.Outbound> sent = new ArrayList<>();
    private final List<String> output = new ArrayList<>();
    private final List<String> errors = new ArrayList<>();
    private final GatewayDispatcher.Log log = new GatewayDispatcher.Log() {
        @Override public void output(String message) { output.add(message); }
        @Override public void error(String message) { errors.add(message); }
    };

    private static GatewayDispatcher.Request request(String host, String path, String httpVersion) {
        return new GatewayDispatcher.Request(true, host, path, httpVersion);
    }
    private final GatewayDispatcher.Sender<String> answering = (outbound, timeout) -> {
        sent.add(outbound);
        return "answer from " + outbound.host();
    };

    private static Map<String, DomainConfig> mapped(String domain, String... gatewayUrls) {
        DomainConfig config = new DomainConfig(domain);
        for (String url : gatewayUrls) config.addGateway(new GatewayConfig(url, "us-east-1"));
        Map<String, DomainConfig> mappings = new ConcurrentHashMap<>();
        mappings.put(domain, config);
        return mappings;
    }

    private GatewayDispatcher dispatcher(Map<String, DomainConfig> mappings) {
        return new GatewayDispatcher(new Settings(true, mappings, false), log);
    }

    @Test void sendsAnHttp1RequestToAMappedDomainUpstreamAsHttp1() {
        var result = dispatcher(mapped(DOMAIN, EAST))
                .dispatch(request(DOMAIN, "/cart?id=1", "HTTP/1.1"), answering);

        assertEquals(new GatewayDispatcher.Answered<>("answer from " + EAST_HOST), result);
        assertEquals(1, sent.size());
        assertEquals(GatewayDispatcher.Protocol.HTTP_1, sent.get(0).protocol());
    }

    @Test void rewritesTheRequestOntoTheGatewayStagePath() {
        dispatcher(mapped(DOMAIN, EAST)).dispatch(request(DOMAIN, "/cart/items?id=1&q=a%20b", "HTTP/1.1"), answering);

        assertEquals(new GatewayDispatcher.Outbound(EAST, EAST_HOST, 443, true, "/v1/cart/items?id=1&q=a%20b", EAST_HOST, null,
                GatewayDispatcher.Protocol.HTTP_1), sent.get(0));
    }

    @Test void keepsAStagePathThatEndsInASlashAndAnExplicitPort() {
        dispatcher(mapped(DOMAIN, "http://gw.example.net:8080/stage/")).dispatch(request(DOMAIN, "/", "HTTP/1.1"),
                answering);

        var outbound = sent.get(0);
        assertEquals("gw.example.net", outbound.host());
        assertEquals(8080, outbound.port());
        assertFalse(outbound.https());
        assertEquals("/stage/", outbound.path());
    }

    @Test void namesTheTargetInXOriginalHostOnlyWhenAsked() {
        new GatewayDispatcher(new Settings(true, mapped(DOMAIN, EAST), true), log)
                .dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);
        dispatcher(mapped(DOMAIN, EAST)).dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);

        assertEquals(DOMAIN, sent.get(0).originalHost());
        assertNull(sent.get(1).originalHost());
    }

    @Test void passesThroughRequestsToDomainsThatAreNotMapped() {
        var result = dispatcher(mapped(DOMAIN, EAST))
                .dispatch(request("other.example.com", "/", "HTTP/1.1"), answering);

        assertEquals(new GatewayDispatcher.PassThrough<>(), result);
        assertTrue(sent.isEmpty());
    }

    @Test void passesThroughWhileTheMasterSwitchIsOffOrTheMappingIsPausedOrEmpty() {
        var request = request(DOMAIN, "/", "HTTP/1.1");
        var masterOff = new GatewayDispatcher(new Settings(false, mapped(DOMAIN, EAST), false), log).dispatch(request, answering);
        var paused = mapped(DOMAIN, EAST);
        paused.get(DOMAIN).setEnabled(false);
        var whilePaused = dispatcher(paused).dispatch(request, answering);
        var empty = dispatcher(mapped(DOMAIN)).dispatch(request, answering);

        assertEquals(List.of(new GatewayDispatcher.PassThrough<>(), new GatewayDispatcher.PassThrough<>(),
                new GatewayDispatcher.PassThrough<>()), List.of(masterOff, whilePaused, empty));
        assertTrue(sent.isEmpty());
    }

    @Test void passesThroughItsOwnSendWhenItComesBackThroughTheHandlerEvenIfTheGatewayHostIsMapped() {
        var mappings = mapped(DOMAIN, EAST);
        mappings.putAll(mapped(EAST_HOST.toUpperCase(), WEST));
        var dispatcher = dispatcher(mappings);
        // Burp passes the rotator's own send through every HTTP handler, the rotator's included.
        GatewayDispatcher.Sender<String> reentering = (outbound, timeout) -> {
            sent.add(outbound);
            var again = dispatcher.dispatch(request(outbound.host(), outbound.path(), "HTTP/1.1"), answering);
            return again instanceof GatewayDispatcher.PassThrough ? "answer from " + outbound.host() : "rotated again";
        };

        var result = dispatcher.dispatch(request(DOMAIN, "/", "HTTP/1.1"), reentering);

        assertEquals(new GatewayDispatcher.Answered<>("answer from " + EAST_HOST), result);
        assertEquals(1, sent.size());
    }

    @Test void answersBadGatewayInTheClientsVersionWhenTheSendFails() {
        GatewayDispatcher.Sender<String> failing = (outbound, timeout) -> {
            sent.add(outbound);
            throw new java.io.IOException("Connection reset");
        };

        var result = dispatcher(mapped(DOMAIN, EAST)).dispatch(request(DOMAIN, "/", "HTTP/1.1"), failing);

        String response = assertInstanceOf(GatewayDispatcher.BadGateway.class, result).response();
        assertTrue(response.startsWith("HTTP/1.1 502 Bad Gateway\r\n"), response);
        assertTrue(response.contains("AWS IP Rotator"), response);
        assertEquals(1, sent.size());
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).contains(EAST) && errors.get(0).contains(DOMAIN) && errors.get(0).contains("Connection reset"),
                errors.get(0));
    }

    @Test void answersBadGatewayWhenNothingComesBack() {
        GatewayDispatcher.Sender<String> silent = (outbound, timeout) -> null;

        var result = dispatcher(mapped(DOMAIN, EAST)).dispatch(request(DOMAIN, "/", "HTTP/2"), silent);

        String response = assertInstanceOf(GatewayDispatcher.BadGateway.class, result).response();
        assertTrue(response.startsWith("HTTP/2 502 Bad Gateway\r\n"), response);
    }

    @Test void answersBadGatewayWithoutSendingWhenTheGatewayUrlIsUnusable() {
        for (String unusable : List.of("not a url", "https:///v1", "ftp://gw.example.net/v1")) {
            var result = dispatcher(mapped(DOMAIN, unusable)).dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);

            assertInstanceOf(GatewayDispatcher.BadGateway.class, result, unusable);
        }
        assertTrue(sent.isEmpty());
    }

    @Test void answersBadGatewayRatherThanPassingThroughWhenChoosingAGatewayFails() {
        DomainConfig racing = new DomainConfig(DOMAIN) {
            @Override public String getNextGatewayUrl() { throw new ArithmeticException("/ by zero"); }
        };
        racing.addGateway(new GatewayConfig(EAST, "us-east-1"));
        Map<String, DomainConfig> mappings = new ConcurrentHashMap<>(Map.of(DOMAIN, racing));

        var result = dispatcher(mappings).dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);

        assertInstanceOf(GatewayDispatcher.BadGateway.class, result);
        assertTrue(sent.isEmpty());
    }

    @Test void theBadGatewayResponseIsAWellFormedPlainTextMessage() {
        var result = dispatcher(mapped(DOMAIN, EAST)).dispatch(request(DOMAIN, "/", "HTTP/1.0"),
                (outbound, timeout) -> null);

        String response = assertInstanceOf(GatewayDispatcher.BadGateway.class, result).response();
        String[] parts = response.split("\r\n\r\n", 2);
        assertEquals("HTTP/1.0 502 Bad Gateway", parts[0].lines().findFirst().orElseThrow());
        assertTrue(parts[0].contains("\r\nContent-Type: text/plain; charset=utf-8"), parts[0]);
        assertTrue(parts[0].contains("\r\nContent-Length: " + parts[1].getBytes(java.nio.charset.StandardCharsets.UTF_8).length),
                parts[0]);
    }

    @Test void logsEachRewriteWithTheHttpVersionItGoesUpstreamIn() {
        dispatcher(mapped(DOMAIN, EAST)).dispatch(request(DOMAIN, "/cart?id=1", "HTTP/1.1"), answering);

        assertEquals(1, output.size());
        String line = output.get(0);
        assertTrue(line.contains("https://" + DOMAIN + "/cart?id=1"), line);
        assertTrue(line.contains("https://" + EAST_HOST + "/v1/cart?id=1"), line);
        assertTrue(line.contains("HTTP version: HTTP/1.1 (as the client sent it)"), line);
        assertTrue(line.contains("Strategy: ROUND ROBIN"), line);
    }

    @Test void matchesTheMappedDomainWhateverItsCase() {
        var result = dispatcher(mapped(DOMAIN, EAST)).dispatch(request("Shop.EXAMPLE.com", "/", "HTTP/1.1"), answering);

        assertInstanceOf(GatewayDispatcher.Answered.class, result);
    }

    @Test void sendsAnHttp2RequestToAMappedDomainUpstreamAsHttp2() {
        dispatcher(mapped(DOMAIN, EAST)).dispatch(request(DOMAIN, "/", "HTTP/2"), answering);

        assertEquals(GatewayDispatcher.Protocol.HTTP_2, sent.get(0).protocol());
    }

    @Test void sendsEveryHttp1VersionUpstreamAsHttp1() {
        var dispatcher = dispatcher(mapped(DOMAIN, EAST));
        dispatcher.dispatch(request(DOMAIN, "/", "HTTP/1.0"), answering);
        dispatcher.dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);

        assertEquals(List.of(GatewayDispatcher.Protocol.HTTP_1, GatewayDispatcher.Protocol.HTTP_1),
                sent.stream().map(GatewayDispatcher.Outbound::protocol).toList());
    }
}

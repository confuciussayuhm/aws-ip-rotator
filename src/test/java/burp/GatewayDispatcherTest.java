package burp;

import org.junit.jupiter.api.Test;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class GatewayDispatcherTest {
    private static final String DOMAIN = "shop.example.com";
    private static final String EAST = "https://abc123defg.execute-api.us-east-1.amazonaws.com/v1";
    private static final String EAST_HOST = "abc123defg.execute-api.us-east-1.amazonaws.com";
    private static final String WEST = "https://xyz789hijk.execute-api.eu-west-1.amazonaws.com/v1/";
    private static final String WEST_HOST = "xyz789hijk.execute-api.eu-west-1.amazonaws.com";

    record Settings(boolean enabled, MappingStore mappings, boolean preserveOriginalHost)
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
        return throughApiGateway("answer from " + outbound.host());
    };

    /** A response as API Gateway sends it: every REST API response carries x-amzn-RequestId. */
    private static GatewayDispatcher.Reply<String> throughApiGateway(String response) {
        return new GatewayDispatcher.Reply<>(response, List.of("Content-Type", "x-amzn-RequestId", "x-amz-apigw-id"));
    }

    private static MappingStore mapped(String domain, String... gatewayUrls) {
        return mapped(new MappingStore(), domain, gatewayUrls);
    }

    /** Adds the domain's mapping to mappings, with the gateways through the store. */
    private static MappingStore mapped(MappingStore mappings, String domain, String... gatewayUrls) {
        mappings.ensure(domain);
        for (String url : gatewayUrls) mappings.addGateway(domain, gateway(url));
        return mappings;
    }

    /**
     * A store whose mapping for domain holds gateway URLs the store refuses, as a project saved by an older version
     * could. Only a stand-in mapping holds them: the store is the one way a gateway enters a real one.
     */
    private static MappingStore mappedPastTheStore(String domain, String... gatewayUrls) {
        List<GatewayConfig> gateways = java.util.Arrays.stream(gatewayUrls).map(GatewayDispatcherTest::gateway).toList();
        var mappings = new MappingStore(name -> new DomainConfig(name) {
            @Override public List<GatewayConfig> getGateways() { return new ArrayList<>(gateways); }
        });
        mappings.ensure(domain);
        return mappings;
    }

    private static GatewayConfig gateway(String url) {
        return new GatewayConfig(url, url.contains(".eu-west-1.") ? "eu-west-1" : "us-east-1");
    }

    private GatewayDispatcher dispatcher(MappingStore mappings) {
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

        assertEquals(new GatewayDispatcher.Outbound(EAST_HOST, 443, true, "/v1/cart/items?id=1&q=a%20b", null,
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

    @Test void passesThroughWhileTheMasterSwitchIsOffOrTheMappingIsPausedWithOrWithoutGateways() {
        var request = request(DOMAIN, "/", "HTTP/1.1");
        var masterOff = new GatewayDispatcher(new Settings(false, mapped(DOMAIN, EAST), false), log).dispatch(request, answering);
        var masterOffEmpty = new GatewayDispatcher(new Settings(false, mapped(DOMAIN), false), log).dispatch(request, answering);
        var paused = mapped(DOMAIN, EAST);
        paused.find(DOMAIN).setEnabled(false);
        var whilePaused = dispatcher(paused).dispatch(request, answering);
        var pausedEmpty = mapped(DOMAIN);
        pausedEmpty.find(DOMAIN).setEnabled(false);
        var whilePausedEmpty = dispatcher(pausedEmpty).dispatch(request, answering);

        assertEquals(List.of(new GatewayDispatcher.PassThrough<>(), new GatewayDispatcher.PassThrough<>(),
                new GatewayDispatcher.PassThrough<>(), new GatewayDispatcher.PassThrough<>()),
                List.of(masterOff, masterOffEmpty, whilePaused, whilePausedEmpty));
        assertTrue(sent.isEmpty());
        assertEquals(List.of(), errors);
    }

    @Test void answersBadGatewaySayingTheMappingHasNoGatewaysWhenAnEnabledMappingIsEmpty() {
        var result = dispatcher(mapped(DOMAIN)).dispatch(request(DOMAIN, "/cart", "HTTP/2"), answering);

        String response = assertInstanceOf(GatewayDispatcher.BadGateway.class, result).response();
        String[] parts = response.split("\r\n\r\n", 2);
        assertEquals("HTTP/2 502 Bad Gateway", parts[0].lines().findFirst().orElseThrow());
        assertTrue(parts[0].contains("\r\nContent-Type: text/plain; charset=utf-8"), parts[0]);
        assertTrue(parts[1].contains("AWS IP Rotator"), parts[1]);
        assertTrue(parts[1].contains("The domain mapping " + DOMAIN + " has no gateways"), parts[1]);
        assertTrue(sent.isEmpty(), "It never passes through to the target");
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).contains(DOMAIN) && errors.get(0).contains("has no gateways"), errors.get(0));
    }

    @Test void routesARequestNowhereWhenItsEnabledMappingIsEmpty() {
        var route = dispatcher(mapped(DOMAIN)).route(request(DOMAIN, "/", "HTTP/1.1"));

        assertEquals(new GatewayDispatcher.Route.Nowhere(), route);
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).contains(DOMAIN) && errors.get(0).contains("has no gateways"), errors.get(0));
    }

    @Test void passesThroughItsOwnSendWhenItComesBackThroughTheHandlerEvenIfTheGatewayHostIsMapped() {
        var mappings = mapped(DOMAIN, EAST);
        mapped(mappings, EAST_HOST.toUpperCase(), WEST);
        var dispatcher = dispatcher(mappings);
        // Burp passes the rotator's own send through every HTTP handler, the rotator's included.
        GatewayDispatcher.Sender<String> reentering = (outbound, timeout) -> {
            sent.add(outbound);
            var again = dispatcher.dispatch(request(outbound.host(), outbound.path(), "HTTP/1.1"), answering);
            return throughApiGateway(again instanceof GatewayDispatcher.PassThrough ? "answer from " + outbound.host() : "rotated again");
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
            var result = dispatcher(mappedPastTheStore(DOMAIN, unusable)).dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);

            assertInstanceOf(GatewayDispatcher.BadGateway.class, result, unusable);
        }
        assertTrue(sent.isEmpty());
    }

    @Test void answersBadGatewayRatherThanPassingThroughWhenChoosingAGatewayFails() {
        DomainConfig racing = new DomainConfig(DOMAIN) {
            @Override public GatewayConfig chooseGateway(List<GatewayConfig> gateways, java.util.Collection<GatewayConfig> tried) {
                throw new ArithmeticException("/ by zero");
            }
        };
        var mappings = new MappingStore(name -> racing);
        mappings.addGateway(DOMAIN, new GatewayConfig(EAST, "us-east-1"));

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

    @Test void answersBadGatewayWhenTheResponseDidNotComeThroughApiGateway() {
        // Burp's own "An unknown error occurred." page: status 200, but none of API Gateway's headers (#4).
        GatewayDispatcher.Sender<String> burpErrorPage = (outbound, timeout) -> {
            sent.add(outbound);
            return new GatewayDispatcher.Reply<>("HTTP/1.1 200 OK ... An unknown error occurred.", List.of("Content-Type", "Content-Length"));
        };

        var result = dispatcher(mapped(DOMAIN, EAST)).dispatch(request(DOMAIN, "/", "HTTP/1.1"), burpErrorPage);

        String response = assertInstanceOf(GatewayDispatcher.BadGateway.class, result).response();
        assertTrue(response.startsWith("HTTP/1.1 502 Bad Gateway\r\n"), response);
        assertEquals(1, errors.size());
        assertTrue(errors.get(0).contains("not an API Gateway response"), errors.get(0));
    }

    @Test void retriesOnAnotherGatewayOfTheMappingWhenTheChosenOneFailsBeforeItAnswers() {
        GatewayDispatcher.Sender<String> eastFails = (outbound, timeout) -> {
            sent.add(outbound);
            if (outbound.host().equals(EAST_HOST)) throw new java.io.IOException("Connection reset");
            return throughApiGateway("answer from " + outbound.host());
        };

        var result = dispatcher(mapped(DOMAIN, EAST, WEST)).dispatch(request(DOMAIN, "/cart", "HTTP/1.1"), eastFails);

        assertEquals(new GatewayDispatcher.Answered<>("answer from " + WEST_HOST), result);
        assertEquals(List.of(EAST_HOST, WEST_HOST), sent.stream().map(GatewayDispatcher.Outbound::host).toList());
        assertEquals("/v1/cart", sent.get(1).path());
    }

    private final GatewayDispatcher.Sender<String> failing = (outbound, timeout) -> {
        sent.add(outbound);
        throw new java.io.IOException("Connection reset");
    };

    private static String[] gateways(int count) {
        String[] urls = new String[count];
        for (int i = 0; i < count; i++) urls[i] = "https://gw" + i + "apiid.execute-api.us-east-1.amazonaws.com/v1";
        return urls;
    }

    @Test void triesAtMostThreeDifferentGatewaysBeforeAnsweringBadGateway() {
        var result = dispatcher(mapped(DOMAIN, gateways(5))).dispatch(request(DOMAIN, "/", "HTTP/1.1"), failing);

        assertInstanceOf(GatewayDispatcher.BadGateway.class, result);
        assertEquals(3, sent.size());
        assertEquals(3, sent.stream().map(GatewayDispatcher.Outbound::host).distinct().count());
    }

    @Test void theBadGatewayBodyNamesTheRotatorAndEachGatewayTriedWithItsError() {
        GatewayDispatcher.Sender<String> bothFail = (outbound, timeout) -> {
            sent.add(outbound);
            if (outbound.host().equals(EAST_HOST)) throw new java.net.SocketException("Connection reset");
            return null;
        };

        var result = dispatcher(mapped(DOMAIN, EAST, WEST)).dispatch(request(DOMAIN, "/", "HTTP/1.1"), bothFail);

        String body = assertInstanceOf(GatewayDispatcher.BadGateway.class, result).response().split("\r\n\r\n", 2)[1];
        assertTrue(body.startsWith("AWS IP Rotator "), body);
        assertTrue(body.contains("abc123defg (us-east-1): java.net.SocketException: Connection reset"), body);
        assertTrue(body.contains("xyz789hijk (eu-west-1): no response"), body);
    }

    @Test void logsEachFailedAttemptWithTheDomainTheGatewayTheAttemptAndTheCause() {
        GatewayDispatcher.Sender<String> bothFail = (outbound, timeout) -> {
            sent.add(outbound);
            if (outbound.host().equals(EAST_HOST)) throw new java.net.SocketException("Connection reset");
            return new GatewayDispatcher.Reply<>("Burp's error page", List.of("Content-Type"));
        };

        dispatcher(mapped(DOMAIN, EAST, WEST)).dispatch(request(DOMAIN, "/", "HTTP/1.1"), bothFail);

        assertEquals(2, errors.size());
        String first = errors.get(0);
        String second = errors.get(1);
        for (String part : List.of(DOMAIN, "attempt 1/2", "abc123defg (us-east-1)", "java.net.SocketException: Connection reset")) {
            assertTrue(first.contains(part), part + " in " + first);
        }
        for (String part : List.of(DOMAIN, "attempt 2/2", "xyz789hijk (eu-west-1)", "not an API Gateway response",
                "The client got 502 Bad Gateway")) {
            assertTrue(second.contains(part), part + " in " + second);
        }
        assertFalse(first.contains("The client got 502"), first);
    }

    @Test void relaysAnyResponseFromApiGatewayIncludingA5xxWithoutTryingAnotherGateway() {
        // The target may already have acted on the request: sending it again could repeat a non-idempotent action.
        GatewayDispatcher.Sender<String> gatewayTimesOut = (outbound, timeout) -> {
            sent.add(outbound);
            return throughApiGateway("504 Endpoint request timed out");
        };

        var result = dispatcher(mapped(DOMAIN, gateways(3))).dispatch(request(DOMAIN, "/", "HTTP/1.1"), gatewayTimesOut);

        assertEquals(new GatewayDispatcher.Answered<>("504 Endpoint request timed out"), result);
        assertEquals(1, sent.size());
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test void relaysAnyResponseThroughAGatewayUrlThatIsNotAnExecuteApiStageWithoutTryingAnotherGateway() {
        // A custom domain name, an HTTP API's default stage or another proxy: only an execute-api stage URL is known to
        // answer with API Gateway's request id, so any response from anything else is its answer.
        String customDomain = "https://api.gw.example.net/v1";
        String httpApiDefaultStage = "https://def456ghij.execute-api.us-east-1.amazonaws.com";
        String otherProxy = "http://gw.example.net:8080/stage/";
        GatewayDispatcher.Sender<String> noRequestId = (outbound, timeout) -> {
            sent.add(outbound);
            return new GatewayDispatcher.Reply<>("answer from " + outbound.host(), List.of("Content-Type"));
        };

        for (String gateway : List.of(customDomain, httpApiDefaultStage, otherProxy)) {
            sent.clear();
            var result = dispatcher(mapped(DOMAIN, gateway, EAST, WEST)).dispatch(request(DOMAIN, "/", "HTTP/1.1"), noRequestId);

            assertEquals(new GatewayDispatcher.Answered<>("answer from " + URI.create(gateway).getHost()), result, gateway);
            assertEquals(1, sent.size(), gateway);
        }
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test void acceptsAnHttpApisApigwRequestIdAsAnAnswerThroughApiGateway() {
        GatewayDispatcher.Sender<String> httpApi = (outbound, timeout) -> {
            sent.add(outbound);
            return new GatewayDispatcher.Reply<>("answer", List.of("content-type", "apigw-requestid"));
        };

        var result = dispatcher(mapped(DOMAIN, EAST, WEST)).dispatch(request(DOMAIN, "/", "HTTP/2"), httpApi);

        assertEquals(new GatewayDispatcher.Answered<>("answer"), result);
        assertEquals(1, sent.size());
    }

    @Test void acceptsApiGatewaysRequestIdHeaderInAnyCaseAsHttp2SendsItInLowerCase() {
        GatewayDispatcher.Sender<String> overHttp2 = (outbound, timeout) ->
                new GatewayDispatcher.Reply<>("answer", List.of("content-type", "x-amzn-requestid"));

        var result = dispatcher(mapped(DOMAIN, EAST)).dispatch(request(DOMAIN, "/", "HTTP/2"), overHttp2);

        assertEquals(new GatewayDispatcher.Answered<>("answer"), result);
    }

    @Test void retriesFromTheGatewaysTheMappingHadWhenTheRequestArrivedEvenIfItIsEditedMeanwhile() {
        var mappings = mapped(DOMAIN, EAST, WEST);
        DomainConfig mapping = mappings.find(DOMAIN);
        GatewayDispatcher.Sender<String> editedDuringTheSend = (outbound, timeout) -> {
            sent.add(outbound);
            if (outbound.host().equals(EAST_HOST)) {
                mapping.clearGateways();
                throw new java.io.IOException("Connection reset");
            }
            return throughApiGateway("answer from " + outbound.host());
        };

        var result = dispatcher(mappings).dispatch(request(DOMAIN, "/", "HTTP/1.1"), editedDuringTheSend);

        assertEquals(new GatewayDispatcher.Answered<>("answer from " + WEST_HOST), result);
    }

    @Test void keepsRotatingWhenTheMappingShrinksBehindTheRoundRobinPosition() {
        var mappings = mapped(DOMAIN, gateways(3));
        var dispatcher = dispatcher(mappings);
        dispatcher.dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);
        dispatcher.dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);
        mappings.find(DOMAIN).removeGateway(new GatewayConfig(gateways(3)[2], "us-east-1"));

        var result = dispatcher.dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);

        assertInstanceOf(GatewayDispatcher.Answered.class, result);
        assertEquals(URI.create(gateways(3)[0]).getHost(), sent.get(2).host());
    }

    @Test void rotatesSafelyWhileTheMappingIsEditedConcurrently() throws Exception {
        var mappings = mapped(DOMAIN, EAST);
        DomainConfig mapping = mappings.find(DOMAIN);
        var dispatcher = dispatcher(mappings);
        GatewayDispatcher.Sender<String> quiet = (outbound, timeout) -> throughApiGateway("ok");
        var problems = new java.util.concurrent.ConcurrentLinkedQueue<String>();
        var pool = java.util.concurrent.Executors.newFixedThreadPool(8);
        var start = new java.util.concurrent.CountDownLatch(1);
        var tasks = new ArrayList<java.util.concurrent.Future<?>>();
        for (int w = 0; w < 4; w++) {
            int writer = w;
            tasks.add(pool.submit(() -> {
                start.await();
                for (int i = 0; i < 400; i++) {
                    var gateway = new GatewayConfig("https://w" + writer + "n" + i + ".execute-api.us-east-1.amazonaws.com/v1", "us-east-1");
                    mappings.addGateway(DOMAIN, gateway);
                    if (i % 2 == 0) mapping.removeGateway(gateway);
                }
                return null;
            }));
        }
        for (int r = 0; r < 4; r++) {
            tasks.add(pool.submit(() -> {
                start.await();
                for (int i = 0; i < 400; i++) {
                    var result = dispatcher.dispatch(request(DOMAIN, "/", "HTTP/1.1"), quiet);
                    if (!(result instanceof GatewayDispatcher.Answered)) problems.add(String.valueOf(result));
                }
                return null;
            }));
        }
        start.countDown();
        try {
            for (var task : tasks) task.get(60, java.util.concurrent.TimeUnit.SECONDS);
        } finally {
            pool.shutdownNow();
        }

        assertTrue(problems.isEmpty(), problems.size() + " requests were not answered, first: " + problems.peek());
        assertEquals(1 + 4 * 200, mapping.getGatewayCount(), "every edit kept");
    }

    @Test void triesADifferentGatewayOnEachAttemptWhateverTheStrategy() {
        for (var strategy : DomainConfig.RotationStrategy.values()) {
            sent.clear();
            var mappings = mapped(DOMAIN, gateways(3));
            mappings.find(DOMAIN).setStrategy(strategy);

            var result = dispatcher(mappings).dispatch(request(DOMAIN, "/", "HTTP/1.1"), failing);

            assertInstanceOf(GatewayDispatcher.BadGateway.class, result, strategy.name());
            assertEquals(3, sent.stream().map(GatewayDispatcher.Outbound::host).distinct().count(), strategy.name());
        }
    }

    @Test void answersBadGatewayRatherThanPassingThroughWhenTheMappingHasNoGatewayLeftToUse() {
        // Emptied between the check that the mapping rotates and the choice of a gateway.
        DomainConfig emptied = new DomainConfig(DOMAIN) {
            @Override public List<GatewayConfig> getGateways() { return List.of(); }
        };
        var mappings = new MappingStore(name -> emptied);
        mappings.addGateway(DOMAIN, new GatewayConfig(EAST, "us-east-1"));

        var result = dispatcher(mappings)
                .dispatch(request(DOMAIN, "/", "HTTP/1.1"), answering);

        String response = assertInstanceOf(GatewayDispatcher.BadGateway.class, result).response();
        assertTrue(response.contains("AWS IP Rotator"), response);
        assertTrue(sent.isEmpty());
        assertEquals(1, errors.size());
    }

    @Test void routesARequestForBurpToSendItselfWithoutSendingIt() {
        var route = dispatcher(mapped(DOMAIN, EAST)).route(request(DOMAIN, "/cart", "HTTP/1.1"));

        assertEquals(new GatewayDispatcher.Route.Rewritten(new GatewayDispatcher.Outbound(EAST_HOST, 443, true, "/v1/cart", null,
                GatewayDispatcher.Protocol.HTTP_1)), route);
    }

    @Test void routesPastAnUnusableGatewayUrlToTheNextGateway() {
        var route = dispatcher(mappedPastTheStore(DOMAIN, "ftp://gw.example.net/v1", EAST)).route(request(DOMAIN, "/", "HTTP/1.1"));

        assertEquals(EAST_HOST, assertInstanceOf(GatewayDispatcher.Route.Rewritten.class, route).outbound().host());
        assertEquals(1, errors.size());
    }

    @Test void routesARequestNowhereWhenNoGatewayOfItsMappingCanBeUsed() {
        var route = dispatcher(mappedPastTheStore(DOMAIN, "not a url", "https:///v1")).route(request(DOMAIN, "/", "HTTP/1.1"));

        assertEquals(new GatewayDispatcher.Route.Nowhere(), route);
    }

    @Test void leavesARequestUntouchedForBurpWhenItIsNotTheRotatorsToSend() {
        var mappings = mapped(DOMAIN, EAST);
        mapped(mappings, EAST_HOST, WEST);
        var dispatcher = dispatcher(mappings);

        assertEquals(new GatewayDispatcher.Route.Untouched(), dispatcher.route(request("other.example.com", "/", "HTTP/1.1")));
        assertEquals(new GatewayDispatcher.Route.Untouched(), dispatcher.route(request(EAST_HOST, "/v1/", "HTTP/1.1")));
    }
}

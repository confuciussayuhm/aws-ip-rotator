package burp;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.*;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class RotatorListingTest {
    private static final String SECRET = "sensitive-fixture-not-for-output";
    private static final Duration BUDGET = Duration.ofSeconds(10);
    private static final Object GET_ONLY = new Object();
    // Per region: the REST APIs AWS lists. Per API ID: how its /{proxy+} resource is integrated.
    private final Map<String, List<RestApi>> apis = new ConcurrentHashMap<>();
    private final Map<String, Object> shape = new ConcurrentHashMap<>();
    private final Map<String, String> stage = new ConcurrentHashMap<>();
    private final Set<String> opened = ConcurrentHashMap.newKeySet();
    private final Set<String> inspected = ConcurrentHashMap.newKeySet();
    private final List<Integer> limits = new java.util.concurrent.CopyOnWriteArrayList<>();
    private final GatewayInventory inventory = new GatewayInventory(Region.US_EAST_1, r -> {
        opened.add(r.id());
        return new Rest(r.id());
    }, r -> fail("V2 is never read"));

    @Test void listsOnlyRotatorGatewaysInEveryDefaultRegion() {
        apis.put("us-east-1", List.of(api("rot1", "AWS IP Rotator"), api("lambda1", "orders"), api("plain1", "static")));
        apis.put("eu-west-1", List.of(api("rot2", "fireprox")));
        shape.put("rot1", "https://Target.Example/base/{proxy}");
        stage.put("rot1", "v1");
        shape.put("lambda1", IntegrationType.AWS_PROXY);
        shape.put("rot2", "http://other.example:8080/{proxy}");

        var result = rotators(null, null);
        assertTrue(result.get("complete").getAsBoolean());
        assertEquals(GatewayCreation.REGIONS, regions(result).asList().stream().map(r -> r.getAsJsonObject().get("region").getAsString()).toList());
        regions(result).forEach(r -> assertEquals("COMPLETE", r.getAsJsonObject().get("status").getAsString()));
        assertEquals(Set.copyOf(GatewayCreation.REGIONS), opened);

        var gateways = gateways(result);
        assertEquals(2, gateways.size());
        var first = gateways.get(0).getAsJsonObject();
        assertEquals("us-east-1", first.get("region").getAsString());
        assertEquals("rot1", first.get("apiId").getAsString());
        assertEquals("AWS IP Rotator", first.get("name").getAsString());
        assertEquals(Instant.EPOCH.toString(), first.get("createdDate").getAsString());
        assertEquals("https://Target.Example/base", first.get("targetUrl").getAsString());
        assertEquals("https://rot1.execute-api.us-east-1.amazonaws.com/v1/", first.get("proxyUrl").getAsString());
        var second = gateways.get(1).getAsJsonObject();
        assertEquals("rot2", second.get("apiId").getAsString());
        assertFalse(second.has("proxyUrl"), "An undeployed gateway has no proxy URL");
        assertFalse(result.toString().contains(SECRET));
    }

    @Test void targetFilterKeepsOnlyGatewaysNamedForThatTargetWithThatBackend() {
        apis.put("us-east-1", List.of(api("a", "aws_ip_rotator_target_example"), api("b", "aws_ip_rotator_target_example"),
                api("renamed", "x")));
        shape.put("a", "https://target.example/{proxy}");
        shape.put("b", "https://elsewhere.example/{proxy}");
        shape.put("renamed", "https://target.example/{proxy}");
        var result = rotators(new String[]{"us-east-1"}, "HTTPS://TARGET.example:443/");
        assertEquals(List.of("us-east-1"), List.copyOf(opened));
        assertEquals(1, gateways(result).size());
        assertEquals("a", gateways(result).get(0).getAsJsonObject().get("apiId").getAsString());
        assertEquals(Set.of("a", "b"), inspected, "A gateway under another name is not found by target");
    }

    @Test void readsEveryPageOfARegion() {
        apis.put("us-east-1", List.of(api("p1", "one"), api("p2", "two"), api("p3", "three")));
        for (String id : List.of("p1", "p2", "p3")) shape.put(id, "https://t.example/{proxy}");
        var result = rotators(new String[]{"us-east-1"}, null);
        assertEquals(3, gateways(result).size());
        assertTrue(result.get("complete").getAsBoolean());
    }

    @Test void unreadableRegionsAndApisAreReportedNotHidden() {
        apis.put("us-east-1", List.of(api("ok", "fine"), api("broken", "denied")));
        shape.put("ok", "https://t.example/{proxy}");
        shape.put("broken", denied());
        apis.put("ap-south-1", List.of());
        var result = rotators(new String[]{"us-east-1", "ap-south-1"}, null);
        assertFalse(result.get("complete").getAsBoolean());
        var east = regions(result).get(0).getAsJsonObject();
        assertEquals("PARTIAL", east.get("status").getAsString());
        assertEquals(1, east.get("uninspected").getAsInt());
        var south = regions(result).get(1).getAsJsonObject();
        assertEquals("ERROR", south.get("status").getAsString());
        assertEquals("ACCESS_DENIED", south.get("error").getAsString());
        assertEquals(1, gateways(result).size());
        assertFalse(result.toString().contains(SECRET));
    }

    @Test void slowRegionReportsTimeoutInsteadOfBlockingTheCall() throws Exception {
        var release = new CountDownLatch(1);
        apis.put("us-east-1", List.of(api("fast", "f")));
        shape.put("fast", "https://t.example/{proxy}");
        var slow = new GatewayInventory(Region.US_EAST_1, r -> new Rest(r.id()) {
            @Override public GetRestApisResponse getRestApis(GetRestApisRequest req) {
                if (r.id().equals("eu-west-1")) {
                    try { release.await(10, TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                }
                return super.getRestApis(req);
            }
        }, r -> fail());
        long start = System.nanoTime();
        var result = JsonParser.parseString(slow.rotators(new String[]{"us-east-1", "eu-west-1"}, null, Duration.ofMillis(300))).getAsJsonObject();
        assertTrue(TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - start) < 5);
        release.countDown();
        assertFalse(result.get("complete").getAsBoolean());
        assertEquals("COMPLETE", regions(result).get(0).getAsJsonObject().get("status").getAsString());
        assertEquals("TIMEOUT", regions(result).get(1).getAsJsonObject().get("status").getAsString());
        assertEquals(1, gateways(result).size());
    }

    @Test void invalidArgumentsAreRejectedBeforeAws() {
        for (String[] regions : List.of(new String[]{"cn-north-1"}, new String[]{"us-east-1", "us-east-1"},
                new String[]{"fips-us-east-1"}, new String[]{SECRET}, new String[]{null})) {
            var e = assertThrows(IllegalArgumentException.class, () -> inventory.rotators(regions, null, BUDGET));
            assertFalse(e.getMessage().contains(SECRET));
        }
        for (String target : List.of("ftp://t.example", "https://user:pw@t.example", "https://t.example/?q=1", SECRET)) {
            assertThrows(IllegalArgumentException.class, () -> inventory.rotators(null, target, BUDGET));
        }
        assertTrue(opened.isEmpty());
    }

    @Test void rotatorShapeMatchesTheUiRule() {
        apis.put("us-east-1", List.of(api("vpc", "v"), api("nosuffix", "n"), api("getonly", "g")));
        shape.put("vpc", ConnectionType.VPC_LINK);
        shape.put("nosuffix", "https://t.example/fixed");
        shape.put("getonly", GET_ONLY);
        assertEquals(0, gateways(rotators(new String[]{"us-east-1"}, null)).size());
    }

    @Test void creationCheckInspectsOnlyApisNamedForTheTarget() {
        Target target = Target.parseBackend("https://target.example/base/");
        apis.put("us-east-1", List.of(api("mine", "aws_ip_rotator_target_example"), api("fireprox", "fireprox_target"),
                api("upper", "AWS_IP_ROTATOR_TARGET_EXAMPLE"), api("path", "aws_ip_rotator_target_example"),
                api("lambda", "orders")));
        shape.put("mine", "https://target.example/base/{proxy}");
        shape.put("fireprox", "https://target.example/base/{proxy}");
        shape.put("upper", "https://TARGET.example:443/base/{proxy}");
        shape.put("path", "https://target.example/other/{proxy}");
        shape.put("lambda", IntegrationType.AWS_PROXY);

        GatewayCreation.Lookup lookup = GatewayCreation.check(target, "us-east-1", inventory::creationPage, () -> true);
        assertEquals(GatewayCreation.Check.MATCH, lookup.check());
        assertEquals(List.of("mine", "upper"), lookup.apiIds());
        assertEquals(Set.of("mine", "upper", "path"), inspected, "Only APIs named for the target are inspected");
        assertTrue(limits.stream().allMatch(l -> l == 500), limits.toString());

        apis.put("us-east-1", List.of(api("fireprox", "fireprox_target"), api("lambda", "orders")));
        inspected.clear();
        assertEquals(GatewayCreation.Check.NO_MATCH,
                GatewayCreation.check(target, "us-east-1", inventory::creationPage, () -> true).check());
        assertTrue(inspected.isEmpty());
    }

    @Test void creationCheckIsUnverifiedWhenACandidateCannotBeRead() {
        apis.put("us-east-1", List.of(api("other", "orders"), api("broken", "aws_ip_rotator_t_example")));
        shape.put("broken", denied());
        assertEquals(GatewayCreation.Check.UNKNOWN,
                GatewayCreation.check(Target.parse("https://t.example"), "us-east-1", inventory::creationPage, () -> true).check());
    }

    @Test void gatewayNameFollowsTheCreationTemplate() {
        assertEquals("aws_ip_rotator_a_b_example", AwsIpRotatorManager.gatewayName("https://a.b.example:8443/x/"));
        assertEquals("aws_ip_rotator_a_b_example", AwsIpRotatorManager.gatewayName("http://a.b.example"));
        // No gateway is named for text that is no target: creation refuses it before AWS is asked to import anything
        for (String text : new String[]{"not a url", "https://2001:db8::1", "https://exa mple.com"}) {
            var e = assertThrows(IllegalArgumentException.class, () -> AwsIpRotatorManager.gatewayName(text), text);
            assertEquals("Supply one literal HTTP(S) base URL without credentials, query or fragment.", e.getMessage(), text);
        }
    }

    private JsonObject rotators(String[] regions, String target) {
        return JsonParser.parseString(inventory.rotators(regions, target, BUDGET)).getAsJsonObject();
    }
    private static JsonArray regions(JsonObject o) { return o.getAsJsonArray("regions"); }
    private static JsonArray gateways(JsonObject o) { return o.getAsJsonArray("gateways"); }
    private static RestApi api(String id, String name) {
        return RestApi.builder().id(id).name(name).createdDate(Instant.EPOCH).description(SECRET).build();
    }
    private static RuntimeException denied() { return ApiGatewayException.builder().statusCode(403).message(SECRET).build(); }

    // One page per API so that pagination is always exercised.
    private class Rest implements ApiGatewayClient {
        private final String region;
        Rest(String region) { this.region = region; }
        public GetRestApisResponse getRestApis(GetRestApisRequest req) {
            if (region.equals("ap-south-1") && apis.containsKey("ap-south-1")) throw denied();
            limits.add(req.limit());
            List<RestApi> all = apis.getOrDefault(region, List.of());
            int at = req.position() == null ? 0 : Integer.parseInt(req.position());
            var page = GetRestApisResponse.builder().items(all.subList(Math.min(at, all.size()), Math.min(at + 1, all.size())));
            return (at + 1 < all.size() ? page.position(String.valueOf(at + 1)) : page).build();
        }
        public GetResourcesResponse getResources(GetResourcesRequest req) {
            inspected.add(req.restApiId());
            Object s = shape.get(req.restApiId());
            if (s instanceof RuntimeException e) throw e;
            var root = Resource.builder().id("root").path("/").build();
            if (s == null) return GetResourcesResponse.builder().items(root).build();
            var proxy = Resource.builder().id("proxy-id").path("/{proxy+}");
            if (s == GET_ONLY) proxy.resourceMethods(Map.of("GET", Method.builder().build()));
            return GetResourcesResponse.builder().items(root, proxy.build()).build();
        }
        public GetIntegrationResponse getIntegration(GetIntegrationRequest req) {
            Object s = shape.get(req.restApiId());
            var b = GetIntegrationResponse.builder().type(IntegrationType.HTTP_PROXY).credentials(SECRET);
            if (s instanceof String uri) return b.uri(uri).build();
            if (s instanceof IntegrationType t) return b.type(t).uri("arn:aws:lambda:" + SECRET).build();
            if (s instanceof ConnectionType c) return b.connectionType(c).uri("https://t.example/{proxy}").build();
            return fail("Unexpected integration read for " + req.restApiId());
        }
        public GetStagesResponse getStages(GetStagesRequest req) {
            String name = stage.get(req.restApiId());
            return name == null ? GetStagesResponse.builder().item(List.of()).build()
                    : GetStagesResponse.builder().item(Stage.builder().stageName(name).build()).build();
        }
        public String serviceName() { return "test"; }
        public void close() { }
    }
}

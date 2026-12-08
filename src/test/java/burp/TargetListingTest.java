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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

/** Listing one target's gateways in an account crowded with REST APIs for other targets. */
class TargetListingTest {
    private static final Duration BUDGET = Duration.ofSeconds(ProgressJob.MAX_WAIT_SECONDS);
    private static final int CROWD = 499;
    private static final String TARGET = "https://target.example/base";
    private static final String TARGET_NAME = "aws_ip_rotator_target_example";
    // java.net.URL reads this host and java.net.URI does not. The UI gives its gateway the name below.
    private static final String UNDERSCORE_TARGET = "https://my_host.example.com/base";
    private static final String UNDERSCORE_NAME = "aws_ip_rotator_my_host_example_com";
    // Per region: the REST APIs AWS lists, in order. Per API ID: its /{proxy+} integration URI.
    private final Map<String, List<RestApi>> apis = new ConcurrentHashMap<>();
    private final Map<String, String> backends = new ConcurrentHashMap<>();
    private final Set<String> inspected = ConcurrentHashMap.newKeySet();
    private final GatewayInventory inventory = new GatewayInventory(Region.US_EAST_1, r -> new Crowded(r.id()),
            r -> fail("V2 is never read"));

    @Test void rotatorListingFindsTheTargetsGatewayInACrowdedRegion() {
        crowdWithTarget("us-east-1", "target-east");

        var result = rotators(new String[]{"us-east-1"}, TARGET + "/");

        assertTrue(result.get("complete").getAsBoolean(), result.toString());
        assertEquals(1, gateways(result).size());
        var gateway = gateways(result).get(0).getAsJsonObject();
        assertEquals("us-east-1", gateway.get("region").getAsString());
        assertEquals("target-east", gateway.get("apiId").getAsString());
        assertEquals("https://target.example/base", gateway.get("targetUrl").getAsString());
        assertEquals("https://target-east.execute-api.us-east-1.amazonaws.com/v1/", gateway.get("proxyUrl").getAsString());
        assertOnlyInspected("target-east");
    }

    @Test void oneRotatorListingCoversEveryRotatorRegionOfACrowdedAccount() {
        for (String region : GatewayCreation.REGIONS) crowdWithTarget(region, "target-" + region);

        var result = rotators(null, TARGET);

        assertTrue(result.get("complete").getAsBoolean(), result.toString());
        assertEquals(16, regions(result).size());
        var found = gateways(result).asList().stream().map(g -> g.getAsJsonObject())
                .map(g -> g.get("region").getAsString() + " " + g.get("apiId").getAsString()).toList();
        assertEquals(GatewayCreation.REGIONS.stream().map(r -> r + " target-" + r).toList(), found);
        assertOnlyInspected(GatewayCreation.REGIONS.stream().map(r -> "target-" + r).toArray(String[]::new));
    }

    @Test void inventoryPageForATargetReadsTheWholeCrowdedRegionAndOnlyItsNamedApi() {
        crowdWithTarget("us-east-1", "target-east");

        var page = list("us-east-1", TARGET);

        assertEquals("COMPLETE", page.get("status").getAsString());
        assertTrue(page.get("nextPosition").isJsonNull(), "One inventory read covers a region of 500 APIs");
        assertEquals(1, items(page).size());
        var item = items(page).get(0).getAsJsonObject();
        assertEquals("target-east", item.get("id").getAsString());
        assertEquals("MATCH", item.get("targetMatch").getAsString());
        assertOnlyInspected("target-east");
    }

    @Test void apiNamedForTheTargetThatProxiesElsewhereIsNotReturned() {
        crowdWithTarget("us-east-1", "target-east");
        add("us-east-1", api("impostor", TARGET_NAME), "https://elsewhere.example/base/{proxy}");

        var listing = rotators(new String[]{"us-east-1"}, TARGET);
        assertEquals(List.of("target-east"), gateways(listing).asList().stream().map(g -> g.getAsJsonObject().get("apiId").getAsString()).toList());
        var page = list("us-east-1", TARGET);
        assertEquals(List.of("target-east"), items(page).asList().stream().map(i -> i.getAsJsonObject().get("id").getAsString()).toList());
        assertOnlyInspected("target-east", "impostor");
    }

    @Test void listingsByTargetFindTheGatewayTheUiMadeForAHostWithAnUnderscore() {
        add("us-east-1", api("target-east", TARGET_NAME), TARGET + "/{proxy}");
        add("us-east-1", api("underscore-east", UNDERSCORE_NAME), UNDERSCORE_TARGET + "/{proxy}");

        var listing = rotators(new String[]{"us-east-1"}, UNDERSCORE_TARGET + "/");
        assertTrue(listing.get("complete").getAsBoolean(), listing.toString());
        assertEquals(List.of("underscore-east"), gateways(listing).asList().stream().map(g -> g.getAsJsonObject().get("apiId").getAsString()).toList());
        var page = list("us-east-1", UNDERSCORE_TARGET);
        assertEquals("COMPLETE", page.get("status").getAsString(), page.toString());
        assertEquals(List.of("underscore-east"), items(page).asList().stream().map(i -> i.getAsJsonObject().get("id").getAsString()).toList());
        assertEquals("MATCH", items(page).get(0).getAsJsonObject().get("targetMatch").getAsString());
        assertOnlyInspected("underscore-east");
    }

    @Test void creationForAHostWithAnUnderscoreFindsTheUiGatewayCreatesTheRestAndMapsThemAll() {
        add("us-east-1", api("underscore-east", UNDERSCORE_NAME), UNDERSCORE_TARGET + "/{proxy}");
        apis.put("eu-west-1", List.of());
        List<String> creates = new ArrayList<>();
        Map<String, DomainConfig> domains = new LinkedHashMap<>();
        var creation = new GatewayCreation(inventory::creationPage, inventory::proxyUrl, (t, r, s) -> {
            creates.add(r + " " + t);
            return new GatewayCreation.DeployedGateway(r, "underscore-west", "https://underscore-west.execute-api." + r + ".amazonaws.com/" + s + "/");
        }, (t, g, active) -> MappingAddition.add(domains, t, g, true).toJson(), () -> true, e -> fail(e));

        var out = JsonParser.parseString(creation.create(UNDERSCORE_TARGET, "v1", new String[]{"us-east-1", "eu-west-1"}, true, () -> true))
                .getAsJsonObject();

        var results = out.getAsJsonArray("results");
        assertEquals("EXISTS", results.get(0).getAsJsonObject().get("status").getAsString(), out.toString());
        assertEquals("[\"underscore-east\"]", results.get(0).getAsJsonObject().get("apiIds").toString());
        assertEquals("CREATED", results.get(1).getAsJsonObject().get("status").getAsString(), out.toString());
        assertEquals(List.of("eu-west-1 " + UNDERSCORE_TARGET), creates);
        var mapping = out.getAsJsonObject("mapping");
        assertEquals("my_host.example.com", mapping.get("domain").getAsString(), out.toString());
        assertEquals(2, mapping.get("added").getAsInt());
        assertEquals(List.of("https://underscore-east.execute-api.us-east-1.amazonaws.com/v1",
                "https://underscore-west.execute-api.eu-west-1.amazonaws.com/v1"),
                domains.get("my_host.example.com").getGateways().stream().map(GatewayConfig::getGatewayUrl).toList());
    }

    // Gateway names are lowercase; an older version named the gateway after the host as typed, and it is still matched.
    @Test void creationAndListingsByTargetFindAnOlderGatewayWithAMixedCaseName() {
        add("us-east-1", api("mixed-east", "aws_ip_rotator_Target_Example"), "https://Target.Example/{proxy}");
        var creation = new GatewayCreation(inventory::creationPage, inventory::proxyUrl, (t, r, s) -> fail("Nothing is created"),
                (t, g, active) -> fail("Nothing is mapped"), () -> true, e -> fail(e));

        var out = JsonParser.parseString(creation.create("https://target.example", "v1", new String[]{"us-east-1"}, false, () -> true))
                .getAsJsonObject();

        var region = out.getAsJsonArray("results").get(0).getAsJsonObject();
        assertEquals("EXISTS", region.get("status").getAsString(), out.toString());
        assertEquals("[\"mixed-east\"]", region.get("apiIds").toString());
        var listing = rotators(new String[]{"us-east-1"}, "https://target.example");
        assertEquals(List.of("mixed-east"), gateways(listing).asList().stream().map(g -> g.getAsJsonObject().get("apiId").getAsString()).toList());
        var page = list("us-east-1", "https://target.example");
        assertEquals(List.of("mixed-east"), items(page).asList().stream().map(i -> i.getAsJsonObject().get("id").getAsString()).toList());
    }

    @Test void withoutTargetUrlListingsStillCoverEveryApiWhateverItsName() {
        crowdWithTarget("us-east-1", "target-east");
        add("us-east-1", api("renamed", "my proxy"), TARGET + "/{proxy}");

        var listing = rotators(new String[]{"us-east-1"}, null);
        assertTrue(listing.get("complete").getAsBoolean());
        assertEquals(CROWD + 2, gateways(listing).size());
        assertTrue(gateways(listing).asList().stream().anyMatch(g -> g.getAsJsonObject().get("apiId").getAsString().equals("renamed")));

        var page = list("us-east-1", "");
        assertEquals(25, items(page).size());
        assertEquals("25", page.get("nextPosition").getAsString());
        assertFalse(items(page).get(0).getAsJsonObject().has("targetMatch"));
    }

    /** Backend reads are the cost that grows with the account; only APIs named for the target may have one. */
    private void assertOnlyInspected(String... ids) {
        var unexpected = inspected.stream().filter(id -> !Set.of(ids).contains(id)).count();
        assertEquals(0, unexpected, "Backend reads of APIs not named for the target");
        assertEquals(Set.of(ids), inspected);
    }

    /** CROWD rotator gateways for other targets, with the target's own gateway in the middle. */
    private void crowdWithTarget(String region, String targetId) {
        List<RestApi> list = new ArrayList<>();
        for (int i = 0; i < CROWD; i++) {
            String id = region + "-other-" + i;
            list.add(api(id, "aws_ip_rotator_other" + i + "_example"));
            backends.put(id, "https://other" + i + ".example/{proxy}");
        }
        list.add(CROWD / 2, api(targetId, TARGET_NAME));
        backends.put(targetId, TARGET + "/{proxy}");
        apis.put(region, list);
    }

    private void add(String region, RestApi api, String backend) {
        List<RestApi> list = new ArrayList<>(apis.getOrDefault(region, List.of()));
        list.add(api);
        apis.put(region, list);
        backends.put(api.id(), backend);
    }

    private JsonObject rotators(String[] regions, String target) {
        return JsonParser.parseString(inventory.rotators(regions, target, BUDGET)).getAsJsonObject();
    }
    private JsonObject list(String region, String target) {
        return JsonParser.parseString(inventory.list(region, "REST", "", target)).getAsJsonObject();
    }
    private static JsonArray items(JsonObject o) { return o.getAsJsonArray("items"); }
    private static JsonArray gateways(JsonObject o) { return o.getAsJsonArray("gateways"); }
    private static JsonArray regions(JsonObject o) { return o.getAsJsonArray("regions"); }
    private static RestApi api(String id, String name) { return RestApi.builder().id(id).name(name).createdDate(Instant.EPOCH).build(); }

    // Pages honour the requested limit, as AWS does (up to 500).
    private class Crowded implements ApiGatewayClient {
        private final String region;
        Crowded(String region) { this.region = region; }
        public GetRestApisResponse getRestApis(GetRestApisRequest req) {
            List<RestApi> all = apis.getOrDefault(region, List.of());
            int at = req.position() == null ? 0 : Integer.parseInt(req.position());
            int end = Math.min(at + req.limit(), all.size());
            var page = GetRestApisResponse.builder().items(all.subList(Math.min(at, all.size()), end));
            return (end < all.size() ? page.position(String.valueOf(end)) : page).build();
        }
        public GetResourcesResponse getResources(GetResourcesRequest req) {
            inspected.add(req.restApiId());
            return GetResourcesResponse.builder().items(Resource.builder().id("root").path("/").build(),
                    Resource.builder().id("proxy-id").path("/{proxy+}").build()).build();
        }
        public GetIntegrationResponse getIntegration(GetIntegrationRequest req) {
            return GetIntegrationResponse.builder().type(IntegrationType.HTTP_PROXY).uri(backends.get(req.restApiId())).build();
        }
        public GetStagesResponse getStages(GetStagesRequest req) {
            return GetStagesResponse.builder().item(Stage.builder().stageName("v1").build()).build();
        }
        public String serviceName() { return "test"; }
        public void close() { }
    }
}

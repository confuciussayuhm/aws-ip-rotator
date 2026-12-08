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

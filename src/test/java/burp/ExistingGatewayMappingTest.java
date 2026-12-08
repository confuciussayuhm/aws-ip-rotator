package burp;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

/** create_aws_gateways with addToDomainMapping, in an account that already holds gateways for the target. */
class ExistingGatewayMappingTest {
    private static final String TARGET = "https://target.example/base";
    private static final String TARGET_NAME = "aws_ip_rotator_target_example";
    private static final String DOMAIN = "target.example";
    private static final String US = "us-east-1", EU = "eu-west-1";

    // Per region: the REST APIs AWS lists. Per API ID: its /{proxy+} backend and its stages.
    private final Map<String, List<RestApi>> apis = new ConcurrentHashMap<>();
    private final Map<String, String> backends = new ConcurrentHashMap<>();
    private final Map<String, List<String>> stages = new ConcurrentHashMap<>();
    private final List<String> creates = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, DomainConfig> domains = new LinkedHashMap<>();
    private final List<String> stageReads = Collections.synchronizedList(new ArrayList<>());
    private final List<String> errors = Collections.synchronizedList(new ArrayList<>());
    private boolean master = true;
    private final GatewayInventory inventory = new GatewayInventory(Region.US_EAST_1, r -> new Account(r.id()),
            r -> fail("V2 is never read"));

    @Test void everyRegionExistingStillBuildsTheMapping() {
        existing(US, "east1", "prod");
        existing(EU, "west1", "v1");

        var out = create(US, EU);

        assertEquals("EXISTS", result(out, 0).get("status").getAsString());
        assertEquals("EXISTS", result(out, 1).get("status").getAsString());
        assertTrue(creates.isEmpty());
        var mapping = out.getAsJsonObject("mapping");
        assertEquals(DOMAIN, mapping.get("domain").getAsString());
        assertEquals(2, mapping.get("added").getAsInt());
        assertEquals(2, mapping.get("gatewayCount").getAsInt());
        assertTrue(mapping.get("enabled").getAsBoolean());
        assertTrue(mapping.get("effective").getAsBoolean());
        assertEquals(List.of("https://east1.execute-api.us-east-1.amazonaws.com/prod",
                "https://west1.execute-api.eu-west-1.amazonaws.com/v1"), mappedUrls());
    }

    @Test void createdAndExistingRegionsBothJoinTheMapping() {
        existing(US, "east1", "prod");

        var out = create(EU, US);

        assertEquals("CREATED", result(out, 0).get("status").getAsString());
        assertEquals("EXISTS", result(out, 1).get("status").getAsString());
        assertEquals(List.of(EU), creates);
        assertEquals(2, out.getAsJsonObject("mapping").get("added").getAsInt());
        assertEquals(List.of("https://neweuwest1.execute-api.eu-west-1.amazonaws.com/v1",
                "https://east1.execute-api.us-east-1.amazonaws.com/prod"), mappedUrls());
    }

    @Test void runningTheSameCallAgainAddsNothing() {
        existing(US, "east1", "prod");
        create(EU, US);

        var again = create(EU, US);

        assertEquals("EXISTS", result(again, 0).get("status").getAsString());
        assertEquals("EXISTS", result(again, 1).get("status").getAsString());
        assertEquals(List.of(EU), creates);
        var mapping = again.getAsJsonObject("mapping");
        assertEquals(0, mapping.get("added").getAsInt());
        assertEquals(2, mapping.get("gatewayCount").getAsInt());
        assertEquals(2, mappedUrls().size());
    }

    @Test void existingGatewayWithoutADeployedStageIsLeftOut() {
        var held = new DomainConfig(DOMAIN);
        held.addGateway(new GatewayConfig("https://held.execute-api.ap-south-1.amazonaws.com/v1", "ap-south-1"));
        domains.put(DOMAIN, held);
        existing(US, "east1", "prod");
        existing(EU, "undeployed");

        var out = create(US, EU);

        assertEquals("EXISTS", result(out, 1).get("status").getAsString());
        assertEquals("[\"undeployed\"]", result(out, 1).get("apiIds").toString());
        var mapping = out.getAsJsonObject("mapping");
        assertEquals(1, mapping.get("added").getAsInt());
        assertEquals(2, mapping.get("gatewayCount").getAsInt());
        assertEquals(List.of("https://held.execute-api.ap-south-1.amazonaws.com/v1",
                "https://east1.execute-api.us-east-1.amazonaws.com/prod"), mappedUrls());
    }

    @Test void regionWithSeveralGatewaysAddsExactlyOneThatIsDeployed() {
        existing(US, "undeployed");
        existing(US, "second", "v1");
        existing(US, "third", "v2");

        var out = create(US);

        assertEquals("[\"undeployed\",\"second\",\"third\"]", result(out, 0).get("apiIds").toString());
        assertEquals(1, out.getAsJsonObject("mapping").get("added").getAsInt());
        assertEquals(List.of("https://second.execute-api.us-east-1.amazonaws.com/v1"), mappedUrls());
        assertEquals(0, create(US).getAsJsonObject("mapping").get("added").getAsInt());
    }

    @ParameterizedTest @ValueSource(booleans = {true, false})
    void theOldestDeployedGatewayIsAddedWhicheverOrderTheRegionListsThemIn(boolean newestFirst) {
        Runnable oldest = () -> existing(US, "oldest", Instant.parse("2026-01-01T00:00:00Z"));
        Runnable middle = () -> existing(US, "middle", Instant.parse("2026-02-01T00:00:00Z"), "v1");
        Runnable newest = () -> existing(US, "newest", Instant.parse("2026-03-01T00:00:00Z"), "v1");
        (newestFirst ? List.of(newest, middle, oldest) : List.of(oldest, middle, newest)).forEach(Runnable::run);

        var out = create(US);

        assertEquals(1, out.getAsJsonObject("mapping").get("added").getAsInt());
        assertEquals(List.of("https://middle.execute-api.us-east-1.amazonaws.com/v1"), mappedUrls());
        assertFalse(stageReads.contains("newest"), "Stages are read oldest first, up to the first deployed one");
    }

    @ParameterizedTest @ValueSource(booleans = {true, false})
    void aStageReadThatFailsOnTheOldestGatewayAddsNothingForItsRegion(boolean newestFirst) {
        Runnable oldest = () -> existing(US, "oldest", Instant.parse("2026-01-01T00:00:00Z"), "v1");
        Runnable younger = () -> existing(US, "younger", Instant.parse("2026-02-01T00:00:00Z"), "v1");
        (newestFirst ? List.of(younger, oldest) : List.of(oldest, younger)).forEach(Runnable::run);
        existing(EU, "west1", "v1");
        stages.remove("oldest");

        var out = create(US, EU);

        assertEquals("EXISTS", result(out, 0).get("status").getAsString());
        var mapping = out.getAsJsonObject("mapping");
        assertEquals(1, mapping.get("added").getAsInt());
        assertEquals(List.of("https://west1.execute-api.eu-west-1.amazonaws.com/v1"), mappedUrls());
        assertFalse(stageReads.contains("younger"), "A younger gateway never stands in for one that cannot be read");
        assertEquals(1, errors.size(), errors.toString());
        assertTrue(errors.get(0).contains(US) && errors.get(0).contains("oldest") && errors.get(0).contains("Too Many Requests"),
                errors.get(0));
    }

    @ParameterizedTest @ValueSource(booleans = {true, false})
    void gatewaysCreatedAtTheSameTimeAreChosenByApiId(boolean reversed) {
        Runnable a = () -> existing(US, "agw", "v1");
        Runnable b = () -> existing(US, "bgw", "v1");
        (reversed ? List.of(b, a) : List.of(a, b)).forEach(Runnable::run);

        create(US);

        assertEquals(List.of("https://agw.execute-api.us-east-1.amazonaws.com/v1"), mappedUrls());
    }

    @Test void mappingThatHoldsOneOfTheRegionsGatewaysGainsNothingThere() {
        existing(US, "agw", "v1");
        existing(US, "bgw", "v1");
        held("https://bgw.execute-api.us-east-1.amazonaws.com/v1", US);

        var out = create(US);

        assertEquals("[\"agw\",\"bgw\"]", result(out, 0).get("apiIds").toString());
        var mapping = out.getAsJsonObject("mapping");
        assertEquals(0, mapping.get("added").getAsInt());
        assertEquals(1, mapping.get("gatewayCount").getAsInt());
        assertEquals(List.of("https://bgw.execute-api.us-east-1.amazonaws.com/v1"), mappedUrls());
    }

    // The fields burp-mcp-server's CreationResult, RegionCreation and CreationMapping accept, and no others.
    @Test void resultOfARunThatAddsNothingKeepsTheShapeBurpMcpServerChecks() {
        existing(US, "agw", "v1");
        existing(US, "bgw", "v1");
        held("https://bgw.execute-api.us-east-1.amazonaws.com/v1", US);

        var out = create(US);

        assertEquals(Set.of("targetUrl", "stageName", "state", "completed", "total", "elapsedSeconds", "results", "mapping"),
                out.keySet());
        assertEquals(Set.of("region", "status", "apiIds"), result(out, 0).keySet());
        assertEquals(Set.of("domain", "added", "gatewayCount", "enabled", "effective"), out.getAsJsonObject("mapping").keySet());
    }

    @Test void mappingThatHoldsAnotherGatewayFromTheRegionGainsNothingThere() {
        existing(US, "agw", "v1");
        existing(EU, "west1", "v1");
        held("https://bgw.execute-api.us-east-1.amazonaws.com/v1", US);

        var out = create(US, EU);

        assertEquals("EXISTS", result(out, 0).get("status").getAsString());
        var mapping = out.getAsJsonObject("mapping");
        assertEquals(1, mapping.get("added").getAsInt());
        assertEquals(2, mapping.get("gatewayCount").getAsInt());
        assertEquals(List.of("https://bgw.execute-api.us-east-1.amazonaws.com/v1",
                "https://west1.execute-api.eu-west-1.amazonaws.com/v1"), mappedUrls());
    }

    // A mapping gateway with no region stored counts for the region its execute-api URL names.
    @ParameterizedTest @NullAndEmptySource
    void mappingGatewayWithoutAStoredRegionCoversTheRegionItsUrlNames(String storedRegion) {
        existing(US, "agw", "v1");
        existing(EU, "west1", "v1");
        held("https://bgw.execute-api.us-east-1.amazonaws.com/v1", storedRegion);

        var out = create(US, EU);

        assertEquals(1, out.getAsJsonObject("mapping").get("added").getAsInt());
        assertEquals(List.of("https://bgw.execute-api.us-east-1.amazonaws.com/v1",
                "https://west1.execute-api.eu-west-1.amazonaws.com/v1"), mappedUrls());
    }

    @Test void createdGatewayJoinsAMappingThatHoldsAnotherGatewayFromItsRegion() {
        held("https://bgw.execute-api.us-east-1.amazonaws.com/v1", US);

        var out = create(US);

        assertEquals("CREATED", result(out, 0).get("status").getAsString());
        assertEquals(1, out.getAsJsonObject("mapping").get("added").getAsInt());
        assertEquals(List.of("https://bgw.execute-api.us-east-1.amazonaws.com/v1",
                "https://newuseast1.execute-api.us-east-1.amazonaws.com/v1"), mappedUrls());
    }

    @Test void masterSwitchOffStaysOffAndTheNewMappingIsNotEffective() {
        existing(US, "east1", "prod");
        master = false;

        var mapping = create(US).getAsJsonObject("mapping");

        assertEquals(1, mapping.get("added").getAsInt());
        assertTrue(mapping.get("enabled").getAsBoolean());
        assertFalse(mapping.get("effective").getAsBoolean());
        assertFalse(master);
    }

    @Test void existingGatewayWhoseStagesCannotBeReadIsLeftOut() {
        existing(US, "east1", "prod");
        existing(EU, "unreadable", "v1");
        stages.remove("unreadable");

        var out = create(US, EU);

        assertEquals("EXISTS", result(out, 1).get("status").getAsString());
        assertEquals(1, out.getAsJsonObject("mapping").get("added").getAsInt());
        assertEquals(List.of("https://east1.execute-api.us-east-1.amazonaws.com/prod"), mappedUrls());
    }

    @Test void withoutAddToDomainMappingNoStageIsRead() {
        existing(US, "east1", "prod");

        var out = create(false, US);

        assertEquals("EXISTS", result(out, 0).get("status").getAsString());
        assertFalse(out.has("mapping"));
        assertTrue(stageReads.isEmpty());
        assertTrue(domains.isEmpty());
    }

    private JsonObject create(String... regions) { return create(true, regions); }

    private JsonObject create(boolean addToMapping, String... regions) {
        var creation = new GatewayCreation(inventory::creationPage, inventory::proxyUrl, (t, r, s) -> {
            creates.add(r);
            String id = "new" + r.replace("-", "");
            existing(r, id, s);
            return new GatewayCreation.DeployedGateway(r, id, "https://" + id + ".execute-api." + r + ".amazonaws.com/" + s + "/");
        }, (t, gateways, active) -> MappingAddition.add(domains, t, gateways, master).toJson(), () -> true, errors::add);
        return JsonParser.parseString(creation.create(TARGET, "v1", regions, addToMapping, () -> true)).getAsJsonObject();
    }

    private void existing(String region, String id, String... stageNames) { existing(region, id, Instant.EPOCH, stageNames); }

    private void existing(String region, String id, Instant created, String... stageNames) {
        List<RestApi> list = new ArrayList<>(apis.getOrDefault(region, List.of()));
        list.add(RestApi.builder().id(id).name(TARGET_NAME).createdDate(created).build());
        apis.put(region, list);
        backends.put(id, TARGET + "/{proxy}");
        stages.put(id, List.of(stageNames));
    }

    // A gateway already in the target's mapping, as "Use gateway for mapping" puts it there.
    private void held(String url, String region) {
        domains.computeIfAbsent(DOMAIN, DomainConfig::new).addGateway(new GatewayConfig(url, region));
    }

    private List<String> mappedUrls() {
        return domains.get(DOMAIN).getGateways().stream().map(GatewayConfig::getGatewayUrl).toList();
    }

    private static JsonObject result(JsonObject out, int i) { return out.getAsJsonArray("results").get(i).getAsJsonObject(); }

    private class Account implements ApiGatewayClient {
        private final String region;
        Account(String region) { this.region = region; }
        public GetRestApisResponse getRestApis(GetRestApisRequest req) {
            return GetRestApisResponse.builder().items(apis.getOrDefault(region, List.of())).build();
        }
        public GetResourcesResponse getResources(GetResourcesRequest req) {
            return GetResourcesResponse.builder().items(Resource.builder().id("root").path("/").build(),
                    Resource.builder().id("proxy-id").path("/{proxy+}").build()).build();
        }
        public GetIntegrationResponse getIntegration(GetIntegrationRequest req) {
            return GetIntegrationResponse.builder().type(IntegrationType.HTTP_PROXY).uri(backends.get(req.restApiId())).build();
        }
        public GetStagesResponse getStages(GetStagesRequest req) {
            stageReads.add(req.restApiId());
            if (!stages.containsKey(req.restApiId())) {
                throw TooManyRequestsException.builder().statusCode(429).message("Too Many Requests").build();
            }
            var items = stages.get(req.restApiId()).stream().map(s -> Stage.builder().stageName(s).build()).toList();
            return GetStagesResponse.builder().item(items).build();
        }
        public String serviceName() { return "test"; }
        public void close() { }
    }
}

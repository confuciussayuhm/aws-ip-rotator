package burp;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import software.amazon.awssdk.services.apigateway.model.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** create_aws_gateways with addToDomainMapping, in an account that already holds gateways for the target. */
class ExistingGatewayMappingTest {
    private static final String TARGET = "https://target.example";
    private static final String TARGET_NAME = "aws_ip_rotator_target_example";
    private static final String DOMAIN = "target.example";
    private static final String US = "us-east-1", EU = "eu-west-1";

    private final RotatorAccount account = new RotatorAccount();
    private final List<String> creates = Collections.synchronizedList(new ArrayList<>());
    /** The target text each gateway was created for, in order. */
    private final List<String> createdFor = Collections.synchronizedList(new ArrayList<>());
    private final MappingStore domains = new MappingStore();
    private final List<String> errors = Collections.synchronizedList(new ArrayList<>());
    private boolean master = true;
    private final GatewayInventory inventory = account.inventory();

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

    @Test void createdGatewaysStartTheMappingATargetHasNotGotYet() {
        var out = create(US, EU);

        assertEquals(Set.of(US, EU), Set.copyOf(creates));
        var mapping = out.getAsJsonObject("mapping");
        assertEquals(DOMAIN, mapping.get("domain").getAsString());
        assertEquals(2, mapping.get("added").getAsInt());
        assertEquals(2, mapping.get("gatewayCount").getAsInt());
        assertTrue(mapping.get("enabled").getAsBoolean());
        assertEquals(List.of("https://newuseast1.execute-api.us-east-1.amazonaws.com/v1",
                "https://neweuwest1.execute-api.eu-west-1.amazonaws.com/v1"), mappedUrls());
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
        held("https://held.execute-api.ap-south-1.amazonaws.com/v1", "ap-south-1");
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
        assertFalse(account.stageReads.contains("newest"), "Stages are read oldest first, up to the first deployed one");
    }

    @ParameterizedTest @ValueSource(booleans = {true, false})
    void aStageReadThatFailsOnTheOldestGatewayAddsNothingForItsRegion(boolean newestFirst) {
        Runnable oldest = () -> existing(US, "oldest", Instant.parse("2026-01-01T00:00:00Z"), "v1");
        Runnable younger = () -> existing(US, "younger", Instant.parse("2026-02-01T00:00:00Z"), "v1");
        (newestFirst ? List.of(younger, oldest) : List.of(oldest, younger)).forEach(Runnable::run);
        existing(EU, "west1", "v1");
        account.failStageReads("oldest");

        var out = create(US, EU);

        assertEquals("EXISTS", result(out, 0).get("status").getAsString());
        var mapping = out.getAsJsonObject("mapping");
        assertEquals(1, mapping.get("added").getAsInt());
        assertEquals(List.of("https://west1.execute-api.eu-west-1.amazonaws.com/v1"), mappedUrls());
        assertFalse(account.stageReads.contains("younger"), "A younger gateway never stands in for one that cannot be read");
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

    // The created gateway still exists in AWS; only the mapping leaves it out.
    @Test void mappingThatHoldsAGatewayFromACreatedGatewaysRegionGainsNothingThere() {
        held("https://bgw.execute-api.us-east-1.amazonaws.com/v1", US);

        var out = create(US, EU);

        assertEquals("CREATED", result(out, 0).get("status").getAsString());
        assertEquals("newuseast1", result(out, 0).get("apiId").getAsString());
        assertEquals("CREATED", result(out, 1).get("status").getAsString());
        var mapping = out.getAsJsonObject("mapping");
        assertEquals(1, mapping.get("added").getAsInt());
        assertEquals(2, mapping.get("gatewayCount").getAsInt());
        assertEquals(List.of("https://bgw.execute-api.us-east-1.amazonaws.com/v1",
                "https://neweuwest1.execute-api.eu-west-1.amazonaws.com/v1"), mappedUrls());
    }

    @Test void aTargetWithAPathGetsGatewaysForItsHostAndANoteNamingIt() {
        var out = create("https://Target.example/base/", true, US);

        assertEquals(List.of("https://target.example"), createdFor);
        assertEquals("https://Target.example/base/", out.get("targetUrl").getAsString());
        assertEquals(Set.of("targetUrl", "note", "stageName", "state", "completed", "total", "elapsedSeconds", "results", "mapping"),
                out.keySet());
        assertEquals("Dropped the path /base of https://target.example: a domain mapping sends every path of its host through "
                + "each of its gateways, so a gateway serves a whole host. These gateways are for https://target.example.",
                out.get("note").getAsString());
        assertEquals(List.of("https://newuseast1.execute-api.us-east-1.amazonaws.com/v1"), mappedUrls());
    }

    @Test void aTargetWithAPathFindsItsHostsGatewayAsExisting() {
        existing(US, "east1", "prod");

        var out = create("https://target.example/base", true, US);

        assertEquals("EXISTS", result(out, 0).get("status").getAsString());
        assertTrue(creates.isEmpty());
        assertEquals(List.of("https://east1.execute-api.us-east-1.amazonaws.com/prod"), mappedUrls());
    }

    // A gateway made for a path before #9 is another target's: the run makes one for the host beside it.
    @Test void aGatewayMadeForAPathOfTheHostIsNeitherFoundNorMapped() {
        existing("https://target.example/base", US, "pathgw", Instant.EPOCH, "v1");

        var out = create(US);

        assertEquals("CREATED", result(out, 0).get("status").getAsString());
        assertEquals(List.of("https://newuseast1.execute-api.us-east-1.amazonaws.com/v1"), mappedUrls());
    }

    @Test void aTargetWithoutAPathGetsNoNote() {
        assertFalse(create("https://target.example/", true, US).has("note"));
        assertEquals(List.of("https://target.example"), createdFor);
    }

    @Test void gatewaysForAPathOfTheHostNeverJoinTheMapping() {
        held("https://bgw.execute-api.eu-west-1.amazonaws.com/v1", EU);
        var made = List.of(new GatewayCreation.DeployedGateway(US, "pathgw", "https://pathgw.execute-api.us-east-1.amazonaws.com/v1/"));

        var refused = new ArrayList<String>();

        var result = MappingAddition.add(domains, Target.parse(TARGET + "/base"), made, master, refused::add);

        assertEquals(0, result.added());
        assertEquals(1, refused.size());
        assertTrue(refused.get(0).contains("/base"), refused.get(0));
        assertEquals(List.of("https://bgw.execute-api.eu-west-1.amazonaws.com/v1"), mappedUrls());
    }

    @Test void aGatewayTheStoreRefusesIsLeftOutAndReportedAndTheOthersJoinTheMapping() {
        var made = List.of(
                new GatewayCreation.DeployedGateway(US, "ftpgw", "ftp://ftpgw.execute-api.us-east-1.amazonaws.com/v1/"),
                new GatewayCreation.DeployedGateway(EU, "west1", "https://west1.execute-api.eu-west-1.amazonaws.com/v1/"));
        var refused = new ArrayList<String>();

        var result = MappingAddition.add(domains, Target.parse(TARGET), made, master, refused::add);

        assertEquals(1, result.added());
        assertEquals(1, result.gatewayCount());
        assertEquals(List.of("https://west1.execute-api.eu-west-1.amazonaws.com/v1"), mappedUrls());
        assertEquals(1, refused.size());
        assertTrue(refused.get(0).contains("has the scheme ftp"), refused.get(0));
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
        account.failStageReads("unreadable");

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
        assertTrue(account.stageReads.isEmpty());
        assertTrue(domains.all().isEmpty());
    }

    private JsonObject create(String... regions) { return create(true, regions); }

    private JsonObject create(boolean addToMapping, String... regions) { return create(TARGET, addToMapping, regions); }

    private JsonObject create(String target, boolean addToMapping, String... regions) {
        var creation = new GatewayCreation(inventory::creationPage, inventory::proxyUrl, (t, r, s) -> {
            creates.add(r);
            createdFor.add(t.url());
            String id = "new" + r.replace("-", "");
            existing(t.url(), r, id, Instant.EPOCH, s);
            return new GatewayCreation.DeployedGateway(r, id, "https://" + id + ".execute-api." + r + ".amazonaws.com/" + s + "/");
        }, (t, gateways, active) -> MappingAddition.add(domains, t, gateways, master, errors::add).toJson(), () -> true, errors::add);
        return JsonParser.parseString(creation.create(target, "v1", regions, addToMapping, () -> true)).getAsJsonObject();
    }

    private void existing(String region, String id, String... stageNames) { existing(region, id, Instant.EPOCH, stageNames); }

    private void existing(String region, String id, Instant created, String... stageNames) {
        existing(TARGET, region, id, created, stageNames);
    }

    /** A rotator gateway named for the target's host whose /{proxy+} integration proxies to backend. */
    private void existing(String backend, String region, String id, Instant created, String... stageNames) {
        account.add(region, RestApi.builder().id(id).name(TARGET_NAME).createdDate(created).build(), backend + "/{proxy}", stageNames);
    }

    // A gateway already in the target's mapping, as "Use gateway for mapping" puts it there.
    private void held(String url, String region) {
        domains.addGateway(DOMAIN, new GatewayConfig(url, region));
    }

    private List<String> mappedUrls() {
        return domains.find(DOMAIN).getGateways().stream().map(GatewayConfig::getGatewayUrl).toList();
    }

    private static JsonObject result(JsonObject out, int i) { return out.getAsJsonArray("results").get(i).getAsJsonObject(); }
}

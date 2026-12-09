package burp;

import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.model.IntegrationType;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Update Gateway repoints a rotator REST API's traffic: both integrations change in the API's own region, a root
 * without ANY gets one, then every stage is deployed, so the stage URLs serve the new target for every method. A step
 * that fails leaves the gateway as it was.
 */
class GatewayUpdateTest {
    private static final Target NEW = Target.parseBackend("https://new.example");

    private final List<Region> regionsAsked = new ArrayList<>();

    /** An update whose only REST API is api, in region; every other region holds none. */
    private GatewayUpdate updateFinding(FakeRestApi api, Region region) {
        return new GatewayUpdate(r -> {
            regionsAsked.add(r);
            return r.equals(region) ? api : new FakeRestApi("someone-else", "https://other.example", "v1");
        });
    }

    @Test void theStageServesTheNewTargetAtTheRootAndBelowItInTheGatewaysOwnRegion() {
        var api = new FakeRestApi("abc123", "https://old.example/base", "v1");

        var result = updateFinding(api, Region.AP_SOUTHEAST_2).update(new GatewayCleanup.Resource("ap-southeast-2", "abc123"), NEW);

        assertTrue(result.updated(), result.message());
        assertEquals("https://new.example/", api.served("v1", "/"));
        assertEquals("https://new.example/x/y", api.served("v1", "/x/y"));
        assertEquals(List.of(Region.AP_SOUTHEAST_2), regionsAsked);
        assertEquals(1, api.closed);
    }

    @Test void theResultGivesThePreviousTargetAsTheTargetParserReadsItAndNoneForOneItRefuses() {
        var api = new FakeRestApi("abc123", "https://OLD.example/base", "v1");
        var odd = new FakeRestApi("abc123", "https://old.example/?v=1", "v1");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);
        var refused = updateFinding(odd, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertEquals(Target.parseBackend("https://old.example/base"), result.previousTarget());
        assertTrue(refused.updated(), refused.message());
        assertNull(refused.previousTarget());
        assertTrue(refused.message().contains("from https://old.example/?v=1 to https://new.example"), refused.message());
    }

    @Test void aRootThatHasAnyGetsNoMethodAddedAndOneDeploymentOfBothChangedIntegrationsGoesToEveryStage() {
        var api = FakeRestApi.current("abc123", "https://old.example", "v1", "prod");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertTrue(result.updated(), result.message());
        assertFalse(result.addedRootAny());
        assertFalse(result.message().contains("ANY on /"), result.message());
        assertEquals(List.of("updateIntegration / ANY https://new.example/",
                "updateIntegration /{proxy+} ANY https://new.example/{proxy}",
                "createDeployment", "updateStage v1 dep-1", "updateStage prod dep-1"), api.changes);
        for (String stage : List.of("v1", "prod")) {
            assertEquals("https://new.example/", api.served(stage, "HEAD", "/"));
            assertEquals("https://new.example/a", api.served(stage, "/a"));
        }
    }

    @Test void aGatewayUpdatedOnceGetsNoSecondAnyOnItsNextUpdate() {
        var api = new FakeRestApi("abc123", "https://old.example", "v1");
        var update = updateFinding(api, Region.US_EAST_1);
        update.update(new GatewayCleanup.Resource("us-east-1", "abc123"), Target.parseBackend("https://old.example"));
        api.changes.clear();

        var result = update.update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertTrue(result.updated(), result.message());
        assertFalse(result.addedRootAny());
        assertEquals(List.of("updateIntegration / GET https://new.example/", "updateIntegration / ANY https://new.example/",
                "updateIntegration /{proxy+} ANY https://new.example/{proxy}",
                "createDeployment", "updateStage v1 dep-2"), api.changes);
    }

    @Test void aRootWithOnlyGetGetsAnAnyMethodToTheNewTargetInTheOneDeploymentEveryStageTakes() {
        var api = new FakeRestApi("abc123", "https://old.example", "v1", "prod");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertTrue(result.updated(), result.message());
        assertEquals(List.of("putMethod / ANY", "putIntegration / ANY https://new.example/",
                "updateIntegration / GET https://new.example/",
                "updateIntegration /{proxy+} ANY https://new.example/{proxy}",
                "createDeployment", "updateStage v1 dep-1", "updateStage prod dep-1"), api.changes);
        for (String stage : List.of("v1", "prod")) {
            for (String method : List.of("GET", "HEAD", "POST", "OPTIONS")) {
                assertEquals("https://new.example/", api.served(stage, method, "/"), method + " / through " + stage);
                assertEquals("https://new.example/a", api.served(stage, method, "/a"), method + " /a through " + stage);
            }
        }
        assertEquals("method.request.header.X-My-X-Forwarded-For", api.forwardedFor(FakeRestApi.ROOT, "ANY"));
    }

    /** The root ANY a created gateway has, as GatewayTemplateTest pins it in the template the rotator imports. */
    @Test void theAnyMethodAddedOnTheRootIsTheOneACreatedGatewaysRootHas() {
        var api = new FakeRestApi("abc123", "https://old.example", "v1");

        updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        var method = api.methodPut;
        assertEquals("NONE", method.authorizationType());
        assertFalse(method.apiKeyRequired());
        assertEquals(Map.of("method.request.header.X-My-X-Forwarded-For", false), method.requestParameters());
        var integration = api.integrationPut;
        assertEquals(IntegrationType.HTTP_PROXY, integration.type());
        assertEquals("ANY", integration.integrationHttpMethod());
        assertEquals("https://new.example/", integration.uri());
        assertEquals("WHEN_NO_MATCH", integration.passthroughBehavior());
        assertEquals(Map.of("integration.request.header.X-Forwarded-For", "method.request.header.X-My-X-Forwarded-For"),
                integration.requestParameters());
    }

    @Test void theResultAndItsMessageSayWhenAnyOnTheRootWasAdded() {
        var api = new FakeRestApi("abc123", "https://old.example", "v1");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertTrue(result.addedRootAny());
        assertTrue(result.message().contains("Added ANY on /, so every method on the root path now reaches the target."),
                result.message());
    }

    @Test void aFailedDeploymentAfterAnyWasAddedRemovesItAndPutsTheIntegrationsAndStagesBack() {
        var api = new FakeRestApi("abc123", "https://old.example/base", "v1", "prod").failOn("updateStage prod dep-1");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertFalse(result.addedRootAny());
        assertTrue(result.message().contains("put back to https://old.example/base"), result.message());
        assertFalse(api.has(FakeRestApi.ROOT, "ANY"));
        assertEquals("https://old.example/base/", api.integration(FakeRestApi.ROOT, "GET"));
        assertEquals("https://old.example/base", GatewayInventory.rotatorBackend(api, "abc123"));
        for (String stage : List.of("v1", "prod")) {
            assertEquals("https://old.example/base/", api.served(stage, "/"));
            assertNull(api.served(stage, "HEAD", "/"));
            assertEquals("https://old.example/base/a", api.served(stage, "/a"));
        }
        assertEquals("deleteMethod / ANY", api.changes.get(api.changes.size() - 1));
    }

    @Test void aFailedIntegrationOfTheAddedAnyRemovesItAndDeploysNothing() {
        var api = new FakeRestApi("abc123", "https://old.example/base", "v1").failOn("putIntegration / ANY");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertTrue(result.message().contains("adding ANY on /") && result.message().contains("put back to https://old.example/base"),
                result.message());
        assertFalse(api.has(FakeRestApi.ROOT, "ANY"));
        assertEquals(List.of("putMethod / ANY", "putIntegration / ANY https://new.example/", "deleteMethod / ANY"), api.changes);
    }

    @Test void aRefusedAnyLeavesTheGatewayUnchangedAndIsNoFailedPutBack() {
        var api = new FakeRestApi("abc123", "https://old.example/base", "v1").failOn("putMethod / ANY");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertTrue(result.message().contains("adding ANY on /") && result.message().contains("Simulated failure")
                && result.message().contains("put back to https://old.example/base"), result.message());
        assertFalse(api.has(FakeRestApi.ROOT, "ANY"));
        assertEquals(List.of("putMethod / ANY"), api.changes);
    }

    @Test void everyRootMethodWithAnHttpProxyIntegrationIsRepointed() {
        var api = new FakeRestApi("abc123", "https://old.example", "v1")
                .method(FakeRestApi.ROOT, "HEAD", IntegrationType.HTTP_PROXY, "https://old.example/")
                .method(FakeRestApi.ROOT, "OPTIONS", IntegrationType.MOCK, null);

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertTrue(result.updated(), result.message());
        assertEquals("https://new.example/", api.integration(FakeRestApi.ROOT, "HEAD"));
        assertNull(api.integration(FakeRestApi.ROOT, "OPTIONS"));
    }

    @Test void aFailedDeploymentNamesTheStageAndLeavesEveryStageAndTheListedTargetAsTheyWere() {
        var api = new FakeRestApi("abc123", "https://old.example/base", "v1", "prod").failOn("updateStage prod dep-1");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertTrue(result.message().contains("deploying stage prod") && result.message().contains("Simulated failure"),
                result.message());
        for (String stage : List.of("v1", "prod")) {
            assertEquals("https://old.example/base/", api.served(stage, "/"));
            assertEquals("https://old.example/base/a", api.served(stage, "/a"));
        }
        assertEquals("https://old.example/base", GatewayInventory.rotatorBackend(api, "abc123"));
        assertEquals("https://old.example/base/", api.integration(FakeRestApi.ROOT, "GET"));
    }

    @Test void aFailedIntegrationUpdateNamesItPutsTheRootBackAndDeploysNothing() {
        var api = new FakeRestApi("abc123", "https://old.example/base", "v1")
                .failOn("updateIntegration /{proxy+} ANY https://new.example/");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertTrue(result.message().contains("updating the /{proxy+} ANY integration"), result.message());
        assertTrue(result.message().contains("put back to https://old.example/base"), result.message());
        assertEquals("https://old.example/base/", api.integration(FakeRestApi.ROOT, "GET"));
        assertEquals("https://old.example/base", GatewayInventory.rotatorBackend(api, "abc123"));
        assertTrue(api.changes.stream().noneMatch(c -> c.startsWith("createDeployment")), api.changes.toString());
    }

    @Test void aFailedPutBackIsReportedWithItsStepAndTheGatewayIsNotReportedUpdated() {
        var api = new FakeRestApi("abc123", "https://old.example/base", "v1")
                .failOn("createDeployment")
                .failOn("updateIntegration /{proxy+} ANY https://old.example/base/");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertTrue(result.message().contains("creating a deployment"), result.message());
        assertTrue(result.message().contains("putting back the /{proxy+} ANY integration")
                && result.message().contains("run Update Gateway again"), result.message());
        assertEquals("https://old.example/base/a", api.served("v1", "/a"));
    }

    @Test void aFailedRemovalOfTheAddedAnyIsReportedWithItsStep() {
        var api = new FakeRestApi("abc123", "https://old.example/base", "v1")
                .failOn("createDeployment")
                .failOn("deleteMethod / ANY");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertFalse(result.addedRootAny());
        assertTrue(result.message().contains("removing the ANY method it added on /")
                && result.message().contains("run Update Gateway again"), result.message());
        assertEquals("https://old.example/base/a", api.served("v1", "/a"));
    }

    @Test void anApiWithNoStageIsLeftUnchanged() {
        var api = new FakeRestApi("abc123", "https://old.example/base");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertTrue(result.message().contains("no stage"), result.message());
        assertEquals(List.of(), api.changes);
    }

    @Test void anApiThatIsNoRotatorGatewayIsLeftUnchanged() {
        var api = new FakeRestApi("abc123", "https://old.example", "v1")
                .method(FakeRestApi.PROXY, "ANY", IntegrationType.MOCK, null);

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertTrue(result.message().contains("no rotator proxy integration"), result.message());
        assertEquals(List.of(), api.changes);
    }

    @Test void aGatewayNotInTheRegionGivenIsReportedAsUnreadable() {
        var api = new FakeRestApi("abc123", "https://old.example", "v1");

        var result = updateFinding(api, Region.EU_WEST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertFalse(result.updated());
        assertTrue(result.message().contains("could not read REST API abc123 in us-east-1")
                && result.message().contains("Invalid API identifier"), result.message());
        assertEquals(List.of(), api.changes);
    }
}

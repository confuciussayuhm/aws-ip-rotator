package burp;

import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.model.IntegrationType;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Update Gateway repoints a rotator REST API's traffic: both integrations change in the API's own region, then every
 * stage is deployed, so the stage URLs serve the new target. A step that fails leaves the gateway as it was.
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

    @Test void oneDeploymentOfBothChangedIntegrationsGoesToEveryStage() {
        var api = new FakeRestApi("abc123", "https://old.example", "v1", "prod");

        var result = updateFinding(api, Region.US_EAST_1).update(new GatewayCleanup.Resource("us-east-1", "abc123"), NEW);

        assertTrue(result.updated(), result.message());
        assertEquals(List.of("updateIntegration / GET https://new.example/",
                "updateIntegration /{proxy+} ANY https://new.example/{proxy}",
                "createDeployment", "updateStage v1 dep-1", "updateStage prod dep-1"), api.changes);
        for (String stage : List.of("v1", "prod")) {
            assertEquals("https://new.example/", api.served(stage, "/"));
            assertEquals("https://new.example/a", api.served(stage, "/a"));
        }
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

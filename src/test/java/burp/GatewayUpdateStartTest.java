package burp;

import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Update Gateway starts only through the extension's AWS connection. With one, it asks for the new target and the
 * update reaches the gateway in its own region. Without one, it shows the Not Connected warning, logs the refusal, asks
 * for no target and makes no AWS client.
 */
class GatewayUpdateStartTest {
    private static final GatewayCleanup.Resource API = new GatewayCleanup.Resource("eu-west-1", "abc123");

    private final FakeRestApi gateway = new FakeRestApi("abc123", "https://old.example", "v1");
    /** The region of each AWS client the connection made. */
    private final List<Region> clientsMade = new ArrayList<>();
    private boolean connected = true;
    private String typed = "https://new.example";
    private int targetsAsked;
    private int notConnectedShown;
    private final List<String> log = new ArrayList<>();

    private final GatewayUpdateStart start = new GatewayUpdateStart(
            () -> connected ? new GatewayUpdate(region -> {
                clientsMade.add(region);
                return gateway;
            }) : null,
            new GatewayUpdateStart.Screen() {
                @Override public void notConnected() { notConnectedShown++; }
                @Override public String askTarget() { targetsAsked++; return typed; }
            },
            log::add);

    /** Runs Update Gateway from its start, as the AWS Gateways table does; the update's result, null if it stopped. */
    private GatewayUpdate.Result updateGateway() {
        var ready = start.start(API);
        if (ready == null) return null;
        return ready.update().update(API, Target.parse(ready.typedTarget()).withoutPath());
    }

    @Test void withAConnectionItAsksForTheTargetAndUpdatesTheGatewayInItsOwnRegion() {
        typed = "  https://new.example/v2  ";

        var result = updateGateway();

        assertTrue(result.updated(), result.message());
        assertEquals(1, targetsAsked);
        assertEquals(List.of(Region.EU_WEST_1), clientsMade);
        assertEquals("https://new.example/a", gateway.served("v1", "/a"));
        assertEquals(0, notConnectedShown);
        assertEquals(List.of(), log);
    }

    @Test void withoutAConnectionItShowsTheNotConnectedWarningAsksForNoTargetAndMakesNoAwsClient() {
        connected = false;

        assertNull(updateGateway());

        assertEquals(1, notConnectedShown);
        assertEquals(0, targetsAsked);
        assertEquals(List.of(), clientsMade);
        assertEquals(List.of(), gateway.changes);
    }

    @Test void withoutAConnectionTheOutputLogRecordsThatUpdateGatewayWasRefusedForTheGateway() {
        connected = false;

        updateGateway();

        assertEquals(1, log.size(), log.toString());
        String line = log.get(0);
        assertTrue(line.contains("Update Gateway") && line.contains("refused") && line.contains("abc123 in eu-west-1")
                && line.contains("no AWS connection") && line.contains("AWS Configuration"), line);
    }

    @Test void cancellingOrLeavingTheTargetBlankStopsItWithoutAnAwsClient() {
        for (String answer : new String[]{null, "   "}) {
            typed = answer;

            assertNull(updateGateway());
        }

        assertEquals(2, targetsAsked);
        assertEquals(List.of(), clientsMade);
        assertEquals(List.of(), gateway.changes);
        assertEquals(0, notConnectedShown);
    }
}

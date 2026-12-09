package burp;

import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

class MappingGatewayListTest {
    private static final String EAST = "https://abc123defg.execute-api.us-east-1.amazonaws.com/v1";
    private static final String WEST = "https://xyz789hijk.execute-api.eu-west-1.amazonaws.com/v1";

    private final MappingStore mappings = new MappingStore();
    private final MappingGatewayList list = new MappingGatewayList(mappings);
    private int changes;

    MappingGatewayListTest() {
        list.onChange(() -> changes++);
    }

    @Test void aGatewayAddedToTheSelectedMappingElsewhereShowsWithoutSelectingTheMappingAgain() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        list.select("api.example.com");
        changes = 0;

        // As Use Selected in the AWS Gateways tab and MCP gateway creation add one: through the store, not the list.
        mappings.addGateway("API.example.com", new GatewayConfig(WEST, "eu-west-1"));

        assertEquals(List.of(EAST, WEST), urls(list.rows()));
        assertEquals(1, changes);
    }

    @Test void aMappingKeptUnderAHostIdnaCannotConvertShowsItsGatewaysWhenSelectedAndTakesNoNewOne() {
        var project = ProjectData.object();
        var saved = ProjectData.object();
        saved.setString("domain", "😀.example");
        var gateway = ProjectData.object();
        gateway.setString("url", EAST);
        gateway.setString("region", "us-east-1");
        saved.setChildObject("gateway_0", gateway);
        project.setChildObject("domain_0", saved);
        mappings.load(project, message -> {});

        list.select("😀.example");

        assertEquals(List.of(EAST), urls(list.rows()));
        var refusal = assertThrows(IllegalArgumentException.class,
                () -> list.add("😀.example", new GatewayConfig(WEST, "eu-west-1"), null));
        assertTrue(refusal.getMessage().startsWith("The host 😀.example holds 😀 (U+1F600), which the extension cannot convert to the xn-- form"), refusal.getMessage());
        assertEquals(List.of(EAST), urls(list.rows()));
    }

    @Test void theSelectedGatewayIsFoundAtWhateverRowTheChangesAroundItLeaveItOn() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        mappings.addGateway("api.example.com", new GatewayConfig(WEST, "eu-west-1"));
        list.select("api.example.com");
        GatewayConfig chosen = list.rows().get(1);

        list.setWeight(chosen, 40);
        assertEquals(1, list.rowOf(chosen));

        list.remove(0);
        assertEquals(0, list.rowOf(chosen));

        list.remove(0);
        assertEquals(-1, list.rowOf(chosen));
        assertEquals(-1, list.rowOf(null));
    }

    @Test void addGatewayWithAUrlTheMappingAlreadyHoldsAddsNoRowAndSaysTheMappingHoldsIt() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        list.select("api.example.com");
        changes = 0;

        var addition = list.add("api.example.com", new GatewayConfig(EAST, "us-east-1"), null);

        assertFalse(addition.added());
        assertEquals("The mapping api.example.com already holds the gateway " + EAST + ", so it was not added again.",
                addition.message());
        assertEquals(List.of(EAST), urls(list.rows()));
        assertEquals(0, changes);
    }

    @Test void addGatewaySaysItAddedTheGatewayWhenTheMappingDidNotHoldIt() {
        list.select("api.example.com");

        var addition = list.add("API.example.com", new GatewayConfig(EAST, "us-east-1"), null);

        assertTrue(addition.added());
        assertEquals("Added gateway to api.example.com: " + EAST + " (region: us-east-1)", addition.message());
        assertEquals(List.of(EAST), urls(list.rows()));
    }

    @Test void aWeightEditKeepsTheGatewayOnItsRowAndRemoveGatewayThenRemovesTheSelectedRow() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        mappings.addGateway("api.example.com", new GatewayConfig(WEST, "eu-west-1"));
        list.select("api.example.com");

        assertTrue(list.setWeight(list.rows().get(0), 40));

        assertEquals(List.of(EAST, WEST), urls(list.rows()));
        assertEquals(List.of(40, 100), list.rows().stream().map(GatewayConfig::getWeight).toList());

        assertEquals(EAST, list.remove(0).getGatewayUrl());

        assertEquals(List.of(WEST), urls(list.rows()));
        assertEquals(List.of(WEST), urls(mappings.find("api.example.com").getGateways()));
    }

    @Test void aGatewayWhoseRestApiAwsDeletedLeavesTheList() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        mappings.addGateway("api.example.com", new GatewayConfig(WEST, "eu-west-1"));
        list.select("api.example.com");
        changes = 0;

        // As Delete Gateway in the AWS Gateways table and delete_aws_gateways take a deleted REST API out of the mappings.
        MappingRemoval.remove(mappings, new GatewayCleanup.Resource("us-east-1", "abc123defg"), true);

        assertEquals(List.of(WEST), urls(list.rows()));
        assertEquals(1, changes);
    }

    @Test void removingTheSelectedMappingEmptiesTheList() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        list.select("api.example.com");
        changes = 0;

        mappings.remove("api.example.com");

        assertEquals(List.of(), list.rows());
        assertEquals(1, changes);
    }

    @Test void clearingTheMappingsEmptiesTheList() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        list.select("api.example.com");
        changes = 0;

        mappings.clear();

        assertEquals(List.of(), list.rows());
        assertEquals(1, changes);
    }

    @Test void aChangeToAnotherMappingLeavesTheListAsItWas() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        list.select("api.example.com");
        changes = 0;

        mappings.addGateway("other.example", new GatewayConfig(WEST, "eu-west-1"));
        mappings.remove("other.example");

        assertEquals(List.of(EAST), urls(list.rows()));
        assertEquals(0, changes);
    }

    @Test void selectingNoMappingEmptiesTheList() {
        mappings.addGateway("api.example.com", new GatewayConfig(EAST, "us-east-1"));
        list.select("api.example.com");

        list.select(null);

        assertEquals(List.of(), list.rows());
        assertNull(list.remove(0), "Remove Gateway with no row selected removes nothing");
        assertEquals(1, mappings.find("api.example.com").getGatewayCount());
    }

    private static List<String> urls(List<GatewayConfig> gateways) {
        return gateways.stream().map(GatewayConfig::getGatewayUrl).toList();
    }
}

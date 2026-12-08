package burp;

import burp.api.montoya.persistence.PersistedObject;
import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/**
 * A mapping sends its host's requests through each of its gateways, and a gateway sends them on to its target. Once
 * Update Gateway points a gateway at another host, it leaves every mapping for a host other than its new target's.
 */
class RetargetedGatewayMappingTest {
    private static final String GW = "https://abc123.execute-api.us-east-1.amazonaws.com/v1";
    private static final String OTHER_GW = "https://xyz789.execute-api.eu-west-1.amazonaws.com/v1";
    private static final GatewayCleanup.Resource API = new GatewayCleanup.Resource("us-east-1", "abc123");

    private final MappingStore mappings = new MappingStore();
    private final PersistedObject project = ProjectData.object();
    private final List<String> log = new ArrayList<>();
    private final MappingUpdates updates = new MappingUpdates(mappings, () -> true,
            new MappingTableModel(mappings, (mapping, enabled) -> {})::show, () -> mappings.save(project, ProjectData::object), log::add);

    @Test void aGatewayPointedAtAnotherHostLeavesEveryMappingForAHostOtherThanItsNewTarget() {
        mappings.addGateway("old.example", new GatewayConfig(GW, "us-east-1"));
        mappings.addGateway("old.example", new GatewayConfig(OTHER_GW, "eu-west-1"));
        mappings.addGateway("alias.example", new GatewayConfig(GW, "us-east-1"));
        mappings.addGateway("new.example", new GatewayConfig(GW, "us-east-1"));

        updates.retargeted(API, Target.parseBackend("https://old.example"), Target.parseBackend("https://new.example"));

        assertEquals(List.of(OTHER_GW), urls(mappings, "old.example"));
        assertEquals(List.of(), urls(mappings, "alias.example"));
        assertEquals(List.of(GW), urls(mappings, "new.example"));
        assertEquals(List.of(
                "Removed REST API abc123 in us-east-1 from mapping alias.example: Update Gateway pointed it at "
                        + "https://new.example, so it would send alias.example's requests to another host.",
                "Removed REST API abc123 in us-east-1 from mapping old.example: Update Gateway pointed it at "
                        + "https://new.example, so it would send old.example's requests to another host."), log);
        var reloaded = new MappingStore();
        reloaded.load(project, line -> {});
        assertEquals(List.of(OTHER_GW), urls(reloaded, "old.example"));
    }

    @Test void aGatewayKeptOnItsHostStaysInEveryMapping() {
        mappings.addGateway("old.example", new GatewayConfig(GW, "us-east-1"));
        mappings.addGateway("alias.example", new GatewayConfig(GW, "us-east-1"));

        updates.retargeted(API, Target.parseBackend("https://old.example/base"), Target.parseBackend("http://OLD.example:8080"));

        assertEquals(List.of(GW), urls(mappings, "old.example"));
        assertEquals(List.of(GW), urls(mappings, "alias.example"));
        assertEquals(List.of(), log);
    }

    @Test void aPreviousTargetNamingNoHostTheRotatorReadsCountsAsAnotherHost() {
        mappings.addGateway("alias.example", new GatewayConfig(GW, "us-east-1"));
        mappings.addGateway("new.example", new GatewayConfig(GW, "us-east-1"));

        // Update Gateway gives no previous target when AWS held one the target parser refuses.
        updates.retargeted(API, null, Target.parseBackend("https://new.example"));

        assertEquals(List.of(), urls(mappings, "alias.example"));
        assertEquals(List.of(GW), urls(mappings, "new.example"));
    }

    private static List<String> urls(MappingStore store, String host) {
        DomainConfig mapping = store.find(host);
        return mapping == null ? List.of() : mapping.getGateways().stream().map(GatewayConfig::getGatewayUrl).toList();
    }
}

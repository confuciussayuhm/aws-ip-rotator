package burp;

import burp.api.montoya.persistence.PersistedObject;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.apigateway.model.RestApi;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/**
 * A saved mapping can hold a gateway made for a path of its host, from before the rotator refused them. The rotator
 * learns a gateway's target only when it reads it from AWS, and takes such a gateway out of its mappings then.
 */
class PathGatewayRemovalTest {
    private static final String PATH_GW = "https://pathgw1234.execute-api.us-east-1.amazonaws.com/v1";
    private static final String HOST_GW = "https://hostgw5678.execute-api.eu-west-1.amazonaws.com/v1";
    private static final GatewayCleanup.Resource PATH_API = new GatewayCleanup.Resource("us-east-1", "pathgw1234");
    private static final GatewayCleanup.Resource HOST_API = new GatewayCleanup.Resource("eu-west-1", "hostgw5678");

    private final MappingStore mappings = new MappingStore();

    @Test void aMappedGatewayReadAsMadeForAPathLeavesItsMappingWithOneLineNamingItAndThePath() {
        mappings.addGateway("target.example", new GatewayConfig(PATH_GW, "us-east-1"));
        mappings.addGateway("target.example", new GatewayConfig(HOST_GW, "eu-west-1"));

        List<String> log = MappingRemoval.removeMadeForAPath(mappings, PATH_API, "https://target.example/base");

        assertEquals(List.of(HOST_GW), urls("target.example"));
        assertEquals(1, log.size(), log.toString());
        assertTrue(log.get(0).contains("pathgw1234") && log.get(0).contains("/base") && log.get(0).contains("target.example"),
                log.get(0));
    }

    @Test void aGatewayReadAsMadeForTheBareHostStays() {
        mappings.addGateway("target.example", new GatewayConfig(HOST_GW, "eu-west-1"));

        assertEquals(List.of(), MappingRemoval.removeMadeForAPath(mappings, HOST_API, "https://target.example"));
        assertEquals(List.of(), MappingRemoval.removeMadeForAPath(mappings, HOST_API, "https://target.example/"));
        assertEquals(List.of(HOST_GW), urls("target.example"));
    }

    @Test void aTargetThatIsNoUrlRemovesNothing() {
        mappings.addGateway("target.example", new GatewayConfig(PATH_GW, "us-east-1"));

        assertEquals(List.of(), MappingRemoval.removeMadeForAPath(mappings, PATH_API, "arn:aws:lambda:us-east-1:1:function:f"));
        assertEquals(List.of(PATH_GW), urls("target.example"));
    }

    @Test void aPathGatewayNoMappingHoldsChangesNothing() {
        mappings.addGateway("target.example", new GatewayConfig(HOST_GW, "eu-west-1"));

        assertEquals(List.of(), MappingRemoval.removeMadeForAPath(mappings, PATH_API, "https://target.example/base"));
        assertEquals(List.of(HOST_GW), urls("target.example"));
    }

    @Test void aTargetAwsReportsWithAPathTakesTheGatewayOutOfTheTableAndTheSavedProjectWithOneLogLine() {
        mappings.addGateway("target.example", new GatewayConfig(PATH_GW, "us-east-1"));
        mappings.addGateway("target.example", new GatewayConfig(HOST_GW, "eu-west-1"));
        PersistedObject project = ProjectData.object();
        mappings.save(project, ProjectData::object);
        var table = new MappingTableModel(mappings, (mapping, enabled) -> {});
        List<String> log = new ArrayList<>();
        var updates = new MappingUpdates(mappings, () -> true, table::show, () -> mappings.save(project, ProjectData::object), log::add);

        updates.targetRead(HOST_API, "https://target.example");
        updates.targetRead(PATH_API, "https://target.example/base");

        assertEquals(List.of(HOST_GW), urls("target.example"));
        assertEquals(1, table.getValueAt(0, 1));
        var reloaded = new MappingStore();
        reloaded.load(project, line -> {});
        assertEquals(List.of(HOST_GW), reloaded.find("target.example").getGateways().stream().map(GatewayConfig::getGatewayUrl).toList());
        assertEquals(List.of("Removed REST API pathgw1234 in us-east-1 from mapping target.example: it was made for the path "
                + "/base of https://target.example: a domain mapping sends every path of its host through each of its gateways, "
                + "so a gateway serves a whole host. Update Gateway to https://target.example to use it again."), log);
    }

    @Test void aTargetWithoutAPathSavesNothing() {
        mappings.addGateway("target.example", new GatewayConfig(HOST_GW, "eu-west-1"));
        List<String> saves = new ArrayList<>();
        var updates = new MappingUpdates(mappings, () -> true, mapping -> {}, () -> saves.add("saved"), saves::add);

        updates.targetRead(HOST_API, "https://target.example/");

        assertEquals(List.of(), saves);
    }

    @Test void everyListingThatReadsAGatewaysTargetFromAwsReportsIt() {
        var account = new RotatorAccount();
        account.add("us-east-1", RestApi.builder().id("pathgw1234").name("aws_ip_rotator_target_example").build(),
                "https://target.example/base/{proxy}", "v1");
        List<String> reads = Collections.synchronizedList(new ArrayList<>());
        var inventory = account.inventory((api, targetUrl) -> reads.add(api.region() + " " + api.id() + " " + targetUrl));
        var budget = Duration.ofSeconds(ProgressJob.MAX_WAIT_SECONDS);

        inventory.rotators(new String[]{"us-east-1"}, null, budget);
        inventory.rotators(new String[]{"us-east-1"}, "https://target.example", budget);
        inventory.list("us-east-1", "REST", "", "https://target.example");
        inventory.creationPage("us-east-1", "", Target.parse("https://target.example"));

        assertEquals(Collections.nCopies(4, "us-east-1 pathgw1234 https://target.example/base"), reads,
                "list_rotator_gateways with and without targetUrl, list_aws_gateways with targetUrl, and the creation check");
    }

    @Test void addGatewayReadsTheTargetOfAStageUrlFromAwsSoTheStoreRefusesAPathGateway() {
        var account = new RotatorAccount();
        account.add("us-east-1", RestApi.builder().id("pathgw1234").name("aws_ip_rotator_target_example").build(),
                "https://target.example/base/{proxy}", "v1");
        List<String> reads = new ArrayList<>();
        var inventory = account.inventory((api, targetUrl) -> reads.add(api.region() + " " + api.id() + " " + targetUrl));

        Target target = inventory.target(PATH_GW);

        assertEquals(Target.parseBackend("https://target.example/base"), target);
        assertEquals(List.of("us-east-1 pathgw1234 https://target.example/base"), reads);
        var refused = assertThrows(IllegalArgumentException.class,
                () -> mappings.addGateway("target.example", new GatewayConfig(PATH_GW, "us-east-1"), target));
        assertTrue(refused.getMessage().contains("/base"), refused.getMessage());
    }

    @Test void aGatewayUrlThatIsNoStageUrlIsNotReadFromAws() {
        var account = new RotatorAccount();

        assertNull(account.inventory().target("https://gateway.example.net/v1"));
        assertEquals(java.util.Set.of(), account.inspected);
    }

    private List<String> urls(String host) {
        return mappings.find(host).getGateways().stream().map(GatewayConfig::getGatewayUrl).toList();
    }
}

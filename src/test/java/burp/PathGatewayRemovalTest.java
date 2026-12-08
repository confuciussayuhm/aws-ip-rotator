package burp;

import org.junit.jupiter.api.Test;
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

    private List<String> urls(String host) {
        return mappings.find(host).getGateways().stream().map(GatewayConfig::getGatewayUrl).toList();
    }
}

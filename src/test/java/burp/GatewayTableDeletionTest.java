package burp;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

/** Delete Gateway in the AWS Gateways table, for one selected row or several, against a stubbed AWS account. */
class GatewayTableDeletionTest {
    private static final String US = "us-east-1", EU = "eu-west-1";

    private final Map<String, DomainConfig> domains = new LinkedHashMap<>();
    private final Map<String, Exception> refusals = new ConcurrentHashMap<>();
    private final List<String> deletedInAws = Collections.synchronizedList(new ArrayList<>());
    private final GatewayTableDeletion deletion = new GatewayTableDeletion(
            (apiId, region) -> {
                if (refusals.containsKey(apiId)) throw refusals.get(apiId);
                deletedInAws.add(apiId);
            },
            gateway -> MappingRemoval.remove(domains, gateway, true),
            gateway -> { });

    @Test void deletingOneGatewayRemovesItsUrlFromEveryMappingThatHeldIt() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU));
        map("zulu.example", mapped("east1", US));

        var failures = deletion.delete(List.of(row("east1", US)));

        assertEquals(List.of(), failures);
        assertEquals(List.of("east1"), deletedInAws);
        assertEquals(List.of(stageUrl("west1", EU)), mappedUrls("alpha.example"));
        assertEquals(List.of(), mappedUrls("zulu.example"));
    }

    private static String stageUrl(String apiId, String region) {
        return "https://" + apiId + ".execute-api." + region + ".amazonaws.com/v1";
    }

    private static GatewayTableDeletion.Gateway row(String apiId, String region) {
        return new GatewayTableDeletion.Gateway(apiId, "aws_ip_rotator_target_example", region);
    }

    private static GatewayConfig mapped(String apiId, String region) {
        return new GatewayConfig(stageUrl(apiId, region), region);
    }

    private void map(String domain, GatewayConfig... gateways) {
        DomainConfig dc = domains.computeIfAbsent(domain, DomainConfig::new);
        for (GatewayConfig g : gateways) dc.addGateway(g);
    }

    private List<String> mappedUrls(String domain) {
        return domains.get(domain).getGateways().stream().map(GatewayConfig::getGatewayUrl).toList();
    }
}

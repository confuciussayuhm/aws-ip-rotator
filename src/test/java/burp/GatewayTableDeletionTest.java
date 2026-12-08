package burp;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

/** Delete Gateway in the AWS Gateways table, for one selected row or several, against a stubbed AWS account. */
class GatewayTableDeletionTest {
    private static final String US = "us-east-1", EU = "eu-west-1";

    private final Map<String, DomainConfig> domains = new LinkedHashMap<>();
    private final Map<String, Exception> refusals = new ConcurrentHashMap<>();
    private final List<String> deletedInAws = Collections.synchronizedList(new ArrayList<>());
    private final List<String> rowsRemoved = Collections.synchronizedList(new ArrayList<>());
    private volatile String unmapFailsFor;
    private final GatewayTableDeletion deletion = new GatewayTableDeletion(
            (apiId, region) -> {
                if (refusals.containsKey(apiId)) throw refusals.get(apiId);
                deletedInAws.add(apiId);
            },
            gateway -> {
                if (gateway.id().equals(unmapFailsFor)) throw new IllegalStateException("Burp UI operation interrupted.");
                MappingRemoval.remove(domains, gateway, true);
            },
            gateway -> rowsRemoved.add(gateway.id()));

    @Test void deletingOneGatewayRemovesItsUrlFromEveryMappingThatHeldIt() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU));
        map("zulu.example", mapped("east1", US));

        var failures = deletion.delete(List.of(row("east1", US)));

        assertEquals(List.of(), failures);
        assertEquals(List.of("east1"), deletedInAws);
        assertEquals(List.of(stageUrl("west1", EU)), mappedUrls("alpha.example"));
        assertEquals(List.of(), mappedUrls("zulu.example"));
    }

    @Test void deletingSeveralGatewaysUnmapsEachOneAwsAcceptedAndLeavesTheRefusedOneMapped() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU), mapped("east2", US));
        map("zulu.example", mapped("west1", EU), mapped("east2", US));
        refusals.put("west1", new Exception("BadRequestException: Active stages pointing to this deployment"));

        var failures = deletion.delete(List.of(row("east1", US), row("west1", EU), row("east2", US)));

        assertEquals(List.of("aws_ip_rotator_target_example (west1) - eu-west-1: "
                + "BadRequestException: Active stages pointing to this deployment"), failures);
        assertEquals(Set.of("east1", "east2"), Set.copyOf(deletedInAws));
        assertEquals(Set.of("east1", "east2"), Set.copyOf(rowsRemoved));
        assertEquals(List.of(stageUrl("west1", EU)), mappedUrls("alpha.example"));
        assertEquals(List.of(stageUrl("west1", EU)), mappedUrls("zulu.example"));
    }

    @Test void aGatewayDeletedInAwsWhoseMappingsCouldNotBeUpdatedIsReportedAndTheOthersStillProceed() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU));
        unmapFailsFor = "east1";

        var failures = deletion.delete(List.of(row("east1", US), row("west1", EU)));

        assertEquals(List.of("aws_ip_rotator_target_example (east1) - us-east-1: deleted in AWS, but the domain mappings "
                + "could not be updated (Burp UI operation interrupted.); remove it from them by hand"), failures);
        assertEquals(Set.of("east1", "west1"), Set.copyOf(rowsRemoved));
        assertEquals(List.of(stageUrl("east1", US)), mappedUrls("alpha.example"));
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

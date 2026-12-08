package burp;

import burp.api.montoya.persistence.PersistedObject;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.apigateway.model.BadRequestException;
import software.amazon.awssdk.services.apigateway.model.NotFoundException;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Delete Gateway in the AWS Gateways table, for one selected row or several, against a stubbed AWS account: the Domain
 * Mappings table and the project file both lose each gateway AWS deleted, or reported not found because it was deleted
 * elsewhere.
 */
class GatewayTableDeletionTest {
    private static final String US = "us-east-1", EU = "eu-west-1";

    private final MappingStore domains = new MappingStore();
    private final MappingTableModel table = new MappingTableModel(domains, (mapping, enabled) -> {});
    /** The gateway list of the Domain Mappings tab, which follows the store. */
    private final MappingGatewayList gatewayList = new MappingGatewayList(domains);
    private final PersistedObject project = ProjectData.object();
    private final List<String> log = Collections.synchronizedList(new ArrayList<>());
    private final MappingUpdates updates = new MappingUpdates(domains, () -> true, table::show,
            () -> domains.save(project, ProjectData::object), log::add);
    private final Map<String, Exception> refusals = new ConcurrentHashMap<>();
    private final List<String> deletedInAws = Collections.synchronizedList(new ArrayList<>());
    private final List<String> rowsRemoved = Collections.synchronizedList(new ArrayList<>());
    private volatile String unmapFailsFor;
    private final GatewayTableDeletion deletion = new GatewayTableDeletion(
            api -> {
                if (refusals.containsKey(api.id())) throw refusals.get(api.id());
                deletedInAws.add(api.id());
            },
            gateway -> {
                if (gateway.id().equals(unmapFailsFor)) throw new IllegalStateException("Burp UI operation interrupted.");
                // The extension makes this call on the event thread, one deletion at a time.
                synchronized (updates) {
                    updates.deleted(gateway);
                }
            },
            gateway -> rowsRemoved.add(gateway.id()));

    @Test void deletingOneGatewayRemovesItsUrlFromEveryMappingThatHeldIt() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU));
        map("zulu.example", mapped("east1", US));

        var failures = deletion.delete(List.of(row("east1", US))).failures();

        assertEquals(List.of(), failures);
        assertEquals(List.of("east1"), deletedInAws);
        assertEquals(List.of(stageUrl("west1", EU)), mappedUrls("alpha.example"));
        assertEquals(List.of(), mappedUrls("zulu.example"));
        assertEquals(Map.of("alpha.example", 1, "zulu.example", 0), tableCounts());
        assertEquals(Map.of("alpha.example", List.of(stageUrl("west1", EU)), "zulu.example", List.of()), savedUrls());
        assertEquals(Set.of("Removed deleted REST API east1 in us-east-1 from mapping alpha.example",
                "Removed deleted REST API east1 in us-east-1 from mapping zulu.example"), Set.copyOf(log));
    }

    @Test void deletingSeveralGatewaysUnmapsEachOneAwsAcceptedAndLeavesTheRefusedOneMapped() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU), mapped("east2", US));
        map("zulu.example", mapped("west1", EU), mapped("east2", US));
        refusals.put("west1", new Exception("BadRequestException: Active stages pointing to this deployment"));

        var failures = deletion.delete(List.of(row("east1", US), row("west1", EU), row("east2", US))).failures();

        assertEquals(List.of("aws_ip_rotator_target_example (west1) - eu-west-1: "
                + "BadRequestException: Active stages pointing to this deployment"), failures);
        assertEquals(Set.of("east1", "east2"), Set.copyOf(deletedInAws));
        assertEquals(Set.of("east1", "east2"), Set.copyOf(rowsRemoved));
        assertEquals(List.of(stageUrl("west1", EU)), mappedUrls("alpha.example"));
        assertEquals(List.of(stageUrl("west1", EU)), mappedUrls("zulu.example"));
        assertEquals(Map.of("alpha.example", 1, "zulu.example", 1), tableCounts());
        assertEquals(Map.of("alpha.example", List.of(stageUrl("west1", EU)), "zulu.example", List.of(stageUrl("west1", EU))),
                savedUrls());
    }

    @Test void aGatewayAwsNoLongerHasLeavesTheTableAndEveryMappingThatHeldIt() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU));
        map("zulu.example", mapped("east1", US));
        gatewayList.select("alpha.example");
        refusals.put("east1", notFound("east1"));

        var failures = deletion.delete(List.of(row("east1", US))).failures();

        assertEquals(List.of(), failures);
        assertEquals(List.of("east1"), rowsRemoved);
        assertEquals(List.of(stageUrl("west1", EU)), mappedUrls("alpha.example"));
        assertEquals(List.of(), mappedUrls("zulu.example"));
        assertEquals(List.of(stageUrl("west1", EU)), gatewayList.rows().stream().map(GatewayConfig::getGatewayUrl).toList());
        assertEquals(Map.of("alpha.example", 1, "zulu.example", 0), tableCounts());
        assertEquals(Map.of("alpha.example", List.of(stageUrl("west1", EU)), "zulu.example", List.of()), savedUrls());
    }

    @Test void theSummaryReportsAGatewayAwsNoLongerHadAsAlreadyGoneAndNotAsAFailedDeletion() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU), mapped("east2", US));
        refusals.put("west1", new Exception("BadRequestException: Active stages pointing to this deployment"));
        refusals.put("east2", notFound("east2"));

        var result = deletion.delete(List.of(row("east1", US), row("west1", EU), row("east2", US)));

        assertEquals(List.of("aws_ip_rotator_target_example (east1) - us-east-1"), result.deleted());
        assertEquals(List.of("aws_ip_rotator_target_example (east2) - us-east-1"), result.alreadyGone());
        assertEquals(List.of("aws_ip_rotator_target_example (west1) - eu-west-1: "
                + "BadRequestException: Active stages pointing to this deployment"), result.failures());
        assertEquals("""
                Deletion complete:

                Deleted: 1 | Already gone: 1 | Failed: 1

                Already gone from AWS, so removed from the table and the domain mappings:
                • aws_ip_rotator_target_example (east2) - us-east-1

                Failed deletions:
                ✗ aws_ip_rotator_target_example (west1) - eu-west-1: BadRequestException: Active stages pointing to this deployment
                """, result.summary());
    }

    @Test void onlyTheOneSelectedGatewayDeletedInAwsEndsWithoutTheSummary() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU), mapped("east2", US));
        refusals.put("west1", new Exception("Too many requests"));
        refusals.put("east2", notFound("east2"));

        assertFalse(deletion.delete(List.of(row("east1", US))).showsSummary());
        assertTrue(deletion.delete(List.of(row("west1", EU))).showsSummary());
        assertTrue(deletion.delete(List.of(row("east2", US))).showsSummary());
        refusals.clear();
        map("zulu.example", mapped("east3", US), mapped("east4", US));
        assertTrue(deletion.delete(List.of(row("east3", US), row("east4", US))).showsSummary());
    }

    @Test void anyOtherAwsErrorLeavesTheGatewayInTheTableAndEveryMappingAndIsAFailedDeletion() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU));
        gatewayList.select("alpha.example");
        refusals.put("east1", BadRequestException.builder().statusCode(400)
                .message("Active stages pointing to this deployment must be moved or deleted").build());

        var result = deletion.delete(List.of(row("east1", US)));

        assertEquals(List.of("aws_ip_rotator_target_example (east1) - us-east-1: "
                + "Active stages pointing to this deployment must be moved or deleted"), result.failures());
        assertEquals(List.of(), result.alreadyGone());
        assertEquals(List.of(), rowsRemoved);
        assertEquals(List.of(stageUrl("east1", US), stageUrl("west1", EU)), mappedUrls("alpha.example"));
        assertEquals(List.of(stageUrl("east1", US), stageUrl("west1", EU)),
                gatewayList.rows().stream().map(GatewayConfig::getGatewayUrl).toList());
        assertEquals(Map.of("alpha.example", List.of(stageUrl("east1", US), stageUrl("west1", EU))), savedUrls());
    }

    @Test void aGatewayDeletedInAwsWhoseMappingsCouldNotBeUpdatedIsReportedAndTheOthersStillProceed() {
        map("alpha.example", mapped("east1", US), mapped("west1", EU));
        unmapFailsFor = "east1";

        var failures = deletion.delete(List.of(row("east1", US), row("west1", EU))).failures();

        assertEquals(List.of("aws_ip_rotator_target_example (east1) - us-east-1: deleted in AWS, but the domain mappings "
                + "could not be updated (Burp UI operation interrupted.); remove it from them by hand"), failures);
        assertEquals(Set.of("east1", "west1"), Set.copyOf(rowsRemoved));
        assertEquals(List.of(stageUrl("east1", US)), mappedUrls("alpha.example"));
        assertEquals(Map.of("alpha.example", 1), tableCounts());
        assertEquals(Map.of("alpha.example", List.of(stageUrl("east1", US))), savedUrls());
    }

    /** AWS's answer to deleting a REST API it does not have: deleted in the console, by another Burp or by MCP. */
    private static NotFoundException notFound(String apiId) {
        return NotFoundException.builder().statusCode(404)
                .message("Invalid API identifier specified 123456789012:" + apiId).build();
    }

    private static String stageUrl(String apiId, String region) {
        return "https://" + apiId + ".execute-api." + region + ".amazonaws.com/v1";
    }

    private static GatewayTableDeletion.Gateway row(String apiId, String region) {
        return new GatewayTableDeletion.Gateway(new GatewayCleanup.Resource(region, apiId), "aws_ip_rotator_target_example");
    }

    private static GatewayConfig mapped(String apiId, String region) {
        return new GatewayConfig(stageUrl(apiId, region), region);
    }

    /** A mapping the Domain Mappings table shows and the project saved before the deletion. */
    private void map(String domain, GatewayConfig... gateways) {
        domains.ensure(domain);
        for (GatewayConfig g : gateways) domains.addGateway(domain, g);
        table.show(domains.find(domain));
        domains.save(project, ProjectData::object);
    }

    private List<String> mappedUrls(String domain) {
        return domains.find(domain).getGateways().stream().map(GatewayConfig::getGatewayUrl).toList();
    }

    /** The Gateways column of the Domain Mappings table, by domain. */
    private Map<String, Integer> tableCounts() {
        var counts = new java.util.HashMap<String, Integer>();
        for (int row = 0; row < table.getRowCount(); row++) counts.put((String) table.getValueAt(row, 0), (Integer) table.getValueAt(row, 1));
        return counts;
    }

    /** The mappings a restart loads from the project file, as each one's gateway URLs. */
    private Map<String, List<String>> savedUrls() {
        var reloaded = new MappingStore();
        reloaded.load(project, line -> {});
        var urls = new java.util.HashMap<String, List<String>>();
        for (DomainConfig m : reloaded.all()) urls.put(m.getDomain(), m.getGateways().stream().map(GatewayConfig::getGatewayUrl).toList());
        return urls;
    }
}

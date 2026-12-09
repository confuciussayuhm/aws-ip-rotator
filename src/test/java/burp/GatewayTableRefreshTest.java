package burp;

import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Refresh List fills the AWS Gateways table region by region through the connection it started on. Once Test
 * Connection to AWS replaces that connection, the table and the domain mappings follow the new one, so the refresh adds
 * no row and reads no target from the old one, and its log line says it stopped.
 */
class GatewayTableRefreshTest {
    private static final AwsIpRotatorManager.AwsIpRotatorGateway EAST = gateway("abc123defg", "us-east-1");
    private static final AwsIpRotatorManager.AwsIpRotatorGateway WEST = gateway("xyz789hijk", "eu-west-1");

    private JobConnection connection = JobConnection.CURRENT;
    private final List<String> rows = new ArrayList<>();
    private final List<String> targetsRead = new ArrayList<>();
    private final GatewayTableRefresh refresh = new GatewayTableRefresh(() -> connection,
            g -> rows.add(g.region + " " + g.apiId),
            (api, target) -> targetsRead.add(api.region() + " " + api.id() + " " + target));

    @Test void eachRegionsGatewaysJoinTheTableAndHaveTheirTargetsRead() {
        refresh.listed(List.of(EAST));
        refresh.listed(List.of(WEST));

        assertEquals(List.of("us-east-1 abc123defg", "eu-west-1 xyz789hijk"), rows);
        assertEquals(List.of("us-east-1 abc123defg https://target.example",
                "eu-west-1 xyz789hijk https://target.example"), targetsRead);
        assertEquals("Refreshed gateway list: 2 gateways found across all regions", refresh.finished(2));
    }

    @Test void aRegionListedAfterTheConnectionWasReplacedAddsNoRowAndReadsNoTarget() {
        refresh.listed(List.of(EAST));
        connection = JobConnection.REPLACED;
        refresh.listed(List.of(WEST));

        assertEquals(List.of("us-east-1 abc123defg"), rows);
        assertEquals(List.of("us-east-1 abc123defg https://target.example"), targetsRead);
        String line = refresh.finished(2);
        assertTrue(line.contains("stopped filling the AWS Gateways table")
                && line.contains("Test Connection to AWS replaced"), line);
    }

    @Test void aRegionListedAfterTheExtensionUnloadedAddsNoRowAndReadsNoTarget() {
        connection = JobConnection.UNLOADED;
        refresh.listed(List.of(EAST));

        assertEquals(List.of(), rows);
        assertEquals(List.of(), targetsRead);
    }

    private static AwsIpRotatorManager.AwsIpRotatorGateway gateway(String id, String region) {
        return new AwsIpRotatorManager.AwsIpRotatorGateway(id, "AWS IP Rotator - https://target.example",
                Instant.parse("2026-12-08T10:00:00Z"), "https://target.example",
                "https://" + id + ".execute-api." + region + ".amazonaws.com/v1", region);
    }
}

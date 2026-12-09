package burp;

import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The end of Create Gateway in the AWS Gateways tab. A run whose connection Test Connection to AWS replaced while it ran
 * still reports every gateway it created and every region that failed, and says why none of its gateways joined the AWS
 * Gateways table, which now lists the new connection's gateways.
 */
class CreationReportTest {
    private static final AwsIpRotatorManager.AwsIpRotatorGateway EAST = gateway("abc123defg", "us-east-1");
    private static final AwsIpRotatorManager.AwsIpRotatorGateway WEST = gateway("xyz789hijk", "eu-west-1");
    private static final List<String> FAILED = List.of("ap-south-1: Rate exceeded");
    /** The note mass gateway setup ends with too, for the same reason. */
    private static final String TWO_LEFT_OUT = "2 gateway(s) were not added to the AWS Gateways table: Test Connection to "
            + "AWS replaced the connection they were created through. Refresh List shows them once a connection reaches "
            + "that account again.";

    @Test void aRunOnTheCurrentConnectionAddsEveryGatewayItCreatedToTheTable() {
        var report = new CreationReport(List.of(EAST, WEST), FAILED, null, JobConnection.CURRENT);

        assertEquals(List.of(EAST, WEST), report.rows());
        assertEquals("Gateway creation complete:\n\n✓ us-east-1: abc123defg\n✓ eu-west-1: xyz789hijk\n"
                + "✗ ap-south-1: Rate exceeded\n\nSuccess: 2 | Failed: 1", report.summary());
        assertEquals("Gateway creation complete: 2 succeeded, 1 failed", report.logLine());
    }

    @Test void aRunWhoseConnectionWasReplacedReportsEveryGatewayAndFailureButAddsNoRow() {
        var report = new CreationReport(List.of(EAST, WEST), FAILED, null, JobConnection.REPLACED);

        assertEquals(List.of(), report.rows());
        String summary = report.summary();
        assertTrue(summary.contains("✓ us-east-1: abc123defg\n✓ eu-west-1: xyz789hijk\n✗ ap-south-1: Rate exceeded\n"),
                summary);
        assertTrue(summary.endsWith("Success: 2 | Failed: 1\n\n" + TWO_LEFT_OUT), summary);
        assertEquals("Gateway creation complete: 2 succeeded, 1 failed. " + TWO_LEFT_OUT, report.logLine());
    }

    @Test void aReplacedConnectionThatCreatedNothingHasNoGatewaysToExplain() {
        var report = new CreationReport(List.of(), FAILED, null, JobConnection.REPLACED);

        assertFalse(report.summary().contains("not added to the AWS Gateways table"), report.summary());
        assertTrue(report.summary().contains("✗ ap-south-1: Rate exceeded"), report.summary());
        assertEquals("Gateway creation complete: 0 succeeded, 1 failed", report.logLine());
    }

    @Test void aDroppedTargetPathIsNotedLast() {
        String dropped = "Dropped the path /api. These gateways are for https://target.example.";

        var report = new CreationReport(List.of(EAST), List.of(), dropped, JobConnection.REPLACED);

        assertTrue(report.summary().endsWith("\n\n1 gateway(s) were not added to the AWS Gateways table: Test Connection to "
                + "AWS replaced the connection they were created through. Refresh List shows them once a connection reaches "
                + "that account again.\n\n" + dropped), report.summary());
        assertEquals("Success", report.title());
        assertEquals("Partial Success", new CreationReport(List.of(EAST), FAILED, dropped, JobConnection.CURRENT).title());
    }

    private static AwsIpRotatorManager.AwsIpRotatorGateway gateway(String id, String region) {
        return new AwsIpRotatorManager.AwsIpRotatorGateway(id, "AWS IP Rotator - https://target.example",
                Instant.parse("2026-12-08T10:00:00Z"), "https://target.example",
                "https://" + id + ".execute-api." + region + ".amazonaws.com/v1", region);
    }
}

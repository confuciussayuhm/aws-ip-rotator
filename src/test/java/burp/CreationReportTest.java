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
        assertTrue(summary.contains("Success: 2 | Failed: 1"), summary);
        assertTrue(summary.contains(CreationReport.LEFT_OUT), summary);
        assertTrue(report.logLine().contains(CreationReport.LEFT_OUT), report.logLine());
        assertTrue(CreationReport.LEFT_OUT.contains("not added to the AWS Gateways table")
                && CreationReport.LEFT_OUT.contains("Test Connection to AWS replaced"), CreationReport.LEFT_OUT);
    }

    @Test void aReplacedConnectionThatCreatedNothingHasNoGatewaysToExplain() {
        var report = new CreationReport(List.of(), FAILED, null, JobConnection.REPLACED);

        assertFalse(report.summary().contains(CreationReport.LEFT_OUT), report.summary());
        assertTrue(report.summary().contains("✗ ap-south-1: Rate exceeded"), report.summary());
    }

    @Test void aDroppedTargetPathIsNotedLast() {
        String dropped = "Dropped the path /api. These gateways are for https://target.example.";

        var report = new CreationReport(List.of(EAST), List.of(), dropped, JobConnection.REPLACED);

        assertTrue(report.summary().endsWith(CreationReport.LEFT_OUT + "\n\n" + dropped), report.summary());
        assertEquals("Success", report.title());
        assertEquals("Partial Success", new CreationReport(List.of(EAST), FAILED, dropped, JobConnection.CURRENT).title());
    }

    private static AwsIpRotatorManager.AwsIpRotatorGateway gateway(String id, String region) {
        return new AwsIpRotatorManager.AwsIpRotatorGateway(id, "AWS IP Rotator - https://target.example",
                Instant.parse("2026-12-08T10:00:00Z"), "https://target.example",
                "https://" + id + ".execute-api." + region + ".amazonaws.com/v1", region);
    }
}

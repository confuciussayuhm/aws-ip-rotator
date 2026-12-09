package burp;

import java.util.List;

/**
 * The end of Create Gateway in the AWS Gateways tab: the gateways it created, the regions where creation failed, each
 * as "region: cause", the note on a dropped target path, or null, and what became of the connection it created them
 * through. A run whose connection Test Connection to AWS replaced while it ran still reports every gateway and every
 * failure, but adds none of its gateways to the AWS Gateways table, which lists the new connection's gateways from then
 * on.
 */
record CreationReport(List<AwsIpRotatorManager.AwsIpRotatorGateway> created, List<String> failures, String dropped,
                      JobConnection connection) {
    static final String LEFT_OUT = "Test Connection to AWS replaced the connection these gateways were created through, "
            + "so they were not added to the AWS Gateways table. Refresh List shows them once a connection reaches that "
            + "account again.";

    CreationReport {
        created = List.copyOf(created);
        failures = List.copyOf(failures);
    }

    /** The gateways to add to the AWS Gateways table: none when the connection they were created through was replaced. */
    List<AwsIpRotatorManager.AwsIpRotatorGateway> rows() {
        return connection.fillsTable() ? created : List.of();
    }

    boolean failed() {
        return !failures.isEmpty();
    }

    String title() {
        return failed() ? "Partial Success" : "Success";
    }

    /** The text of the dialog the run ends with. */
    String summary() {
        var text = new StringBuilder("Gateway creation complete:\n\n");
        for (var gateway : created) text.append("✓ ").append(gateway.region).append(": ").append(gateway.apiId).append('\n');
        for (String failure : failures) text.append("✗ ").append(failure).append('\n');
        text.append("\nSuccess: ").append(created.size()).append(" | Failed: ").append(failures.size());
        if (leftOut()) text.append("\n\n").append(LEFT_OUT);
        if (dropped != null) text.append("\n\n").append(dropped);
        return text.toString();
    }

    /** The output log line the run ends with. */
    String logLine() {
        return "Gateway creation complete: " + created.size() + " succeeded, " + failures.size() + " failed"
                + (leftOut() ? ". " + LEFT_OUT : "");
    }

    private boolean leftOut() {
        return !connection.fillsTable() && !created.isEmpty();
    }
}

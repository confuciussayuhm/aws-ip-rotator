package burp;

import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Refresh List in the AWS Gateways table, as each region's listing arrives: adds the region's gateways to the table and
 * reads each one's target for the domain mappings. It does so only while the connection it lists through is still the
 * extension's. Once Test Connection to AWS replaces that connection, or the extension unloads, the table and the
 * mappings follow the new connection, so the refresh adds no row and reads no target from then on. Use on the event
 * thread.
 */
final class GatewayTableRefresh {
    private final Supplier<JobConnection> connection;
    private final Consumer<AwsIpRotatorManager.AwsIpRotatorGateway> row;
    private final BiConsumer<GatewayCleanup.Resource, String> targetRead;
    private boolean stopped;

    /**
     * connection says what became of the connection the refresh lists through; row adds a gateway to the table;
     * targetRead hands the mappings a gateway's target.
     */
    GatewayTableRefresh(Supplier<JobConnection> connection, Consumer<AwsIpRotatorManager.AwsIpRotatorGateway> row,
                        BiConsumer<GatewayCleanup.Resource, String> targetRead) {
        this.connection = connection;
        this.row = row;
        this.targetRead = targetRead;
    }

    /** One region's gateways, as its listing gave them. */
    void listed(List<AwsIpRotatorManager.AwsIpRotatorGateway> gateways) {
        if (stopped || !connection.get().fillsTable()) {
            stopped = true;
            return;
        }
        for (var gateway : gateways) {
            row.accept(gateway);
            targetRead.accept(new GatewayCleanup.Resource(gateway.region, gateway.apiId), gateway.targetUrl);
        }
    }

    /** The output log line once every region has been listed, total gateways in all. */
    String finished(int total) {
        if (!stopped) return "Refreshed gateway list: " + total + " gateways found across all regions";
        return "Refresh List found " + total + " gateways across all regions, but stopped filling the AWS Gateways table"
                + " when Test Connection to AWS replaced the connection it was listing through. Click Refresh List to"
                + " list the gateways the new connection reaches.";
    }
}

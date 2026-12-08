package burp;

import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Refresh List in the AWS Gateways table, as each region's listing arrives: adds the region's gateways to the table and
 * reads each one's target for the domain mappings. It does so only while the connection it lists through is still the
 * extension's. Once Test Connection to AWS replaces that connection, or the extension unloads, the table and the
 * mappings follow the new connection, so the refresh adds no row and reads no target from then on. Use on the event
 * thread.
 */
final class GatewayTableRefresh {
    private final BooleanSupplier current;
    private final Consumer<AwsIpRotatorManager.AwsIpRotatorGateway> row;
    private final BiConsumer<GatewayCleanup.Resource, String> targetRead;
    private boolean stopped;

    /**
     * current says whether the refresh's connection is still the extension's; row adds a gateway to the table;
     * targetRead hands the mappings a gateway's target.
     */
    GatewayTableRefresh(BooleanSupplier current, Consumer<AwsIpRotatorManager.AwsIpRotatorGateway> row,
                        BiConsumer<GatewayCleanup.Resource, String> targetRead) {
        this.current = current;
        this.row = row;
        this.targetRead = targetRead;
    }

    /** One region's gateways, as its listing gave them. */
    void listed(List<AwsIpRotatorManager.AwsIpRotatorGateway> gateways) {
        if (stopped || !current.getAsBoolean()) {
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

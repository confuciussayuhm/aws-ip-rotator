package burp;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The end of mass gateway setup (Send to AWS IP Rotator > Create Gateways), on the UI thread: each gateway the setup
 * created joins its host's domain mapping and the AWS Gateways table, the mappings are saved, and the summary shows.
 * When Test Connection to AWS replaced the connection the setup created its gateways through, they still join their
 * mappings, as they exist in AWS, but not the table, which lists another connection's gateways; the summary says how
 * many it left out. When the extension unloaded, the setup changes and shows nothing.
 */
final class MassSetupEnd {
    /** Where the end of the setup shows in the extension. */
    interface Ui {
        /** Adds a gateway's row to the AWS Gateways table. */
        void row(AwsIpRotatorManager.AwsIpRotatorGateway gateway);

        /** Shows a mapping the setup added gateways to in the Domain Mappings table. */
        void mapping(DomainConfig mapping);

        /** Saves the domain mappings in the project. */
        void saveMappings();

        /** Shows the summary dialog: a warning when a region failed, a host was skipped or a gateway left its mapping out. */
        void summary(String title, String text, boolean warning);

        void output(String line);

        void error(String line);
    }

    /** What the summary and the output log say when count gateways were left out of the AWS Gateways table. */
    static String leftOut(int count) {
        return count + " gateway(s) were not added to the AWS Gateways table: Test Connection to AWS replaced the connection "
                + "they were created through. Refresh List shows them once a connection reaches that account again.";
    }

    private final List<MassSetupHosts.Host> hosts;
    private final List<MassSetupHosts.Skipped> skipped;
    private final MappingStore mappings;
    private final Ui ui;

    /** hosts are those the setup makes gateways for, in the order the summary names them; skipped those it makes none for. */
    MassSetupEnd(List<MassSetupHosts.Host> hosts, List<MassSetupHosts.Skipped> skipped, MappingStore mappings, Ui ui) {
        this.hosts = List.copyOf(hosts);
        this.skipped = List.copyOf(skipped);
        this.mappings = mappings;
        this.ui = ui;
    }

    /**
     * The setup ended: created and failed hold, under each host's domain, the gateways made and the regions that failed,
     * each as "region: cause". cancelled says whether the operator cancelled it; connection, what became of the AWS
     * connection it created the gateways through.
     */
    void finish(Map<String, List<AwsIpRotatorManager.AwsIpRotatorGateway>> created, Map<String, List<String>> failed,
                boolean cancelled, JobConnection connection) {
        if (!connection.reports()) return;
        int totalCreated = 0;
        int totalFailed = 0;
        int domainsWithGateways = 0;
        // Why each created gateway the mapping store refused was left out of its mapping
        List<String> notMapped = new ArrayList<>();

        for (MassSetupHosts.Host host : hosts) {
            List<AwsIpRotatorManager.AwsIpRotatorGateway> gateways = created.getOrDefault(host.domain(), List.of());
            totalFailed += failed.getOrDefault(host.domain(), List.of()).size();
            if (gateways.isEmpty()) continue;
            domainsWithGateways++;
            totalCreated += gateways.size();

            DomainConfig mapping = mappings.ensure(host.domain());
            for (AwsIpRotatorManager.AwsIpRotatorGateway gateway : gateways) {
                try {
                    mappings.addGateway(host.domain(), new GatewayConfig(GatewayConfig.mappingUrl(gateway.proxyUrl), gateway.region),
                            host.target());
                } catch (IllegalArgumentException e) {
                    notMapped.add(host.domain() + ": " + e.getMessage());
                    ui.error("Mass setup left a gateway out of mapping " + host.domain() + ": " + e.getMessage());
                }
                if (connection.fillsTable()) ui.row(gateway);
            }
            ui.mapping(mapping);
        }
        ui.saveMappings();

        StringBuilder summary = new StringBuilder("Mass Setup Complete:\n\n");
        for (MassSetupHosts.Host host : hosts) {
            List<AwsIpRotatorManager.AwsIpRotatorGateway> gateways = created.getOrDefault(host.domain(), List.of());
            if (!gateways.isEmpty()) {
                List<String> regions = gateways.stream().map(g -> g.region).toList();
                summary.append("+ ").append(host.domain()).append(": ").append(gateways.size()).append(" gateway(s) (")
                        .append(String.join(", ", regions)).append(")\n");
            }
            for (String failure : failed.getOrDefault(host.domain(), List.of())) {
                summary.append("x ").append(host.domain()).append(": Failed in ").append(failure).append("\n");
            }
        }
        summary.append("\nTotal: ").append(totalCreated).append(" gateway(s) created across ").append(domainsWithGateways)
                .append(" domain(s)");
        if (totalFailed > 0) summary.append(", ").append(totalFailed).append(" failed");
        // The table lists the extension's connection's gateways, and these were made through another one.
        boolean leftOut = !connection.fillsTable() && totalCreated > 0;
        if (leftOut) summary.append("\n\n").append(leftOut(totalCreated));
        if (!notMapped.isEmpty()) {
            summary.append("\n\nCreated but not added to a domain mapping:");
            for (String reason : notMapped) summary.append("\n- ").append(reason);
        }
        MassSetupHosts.appendSkipped(summary, skipped);
        if (cancelled) summary.append("\n\n(Operation was cancelled)");

        boolean clean = totalFailed == 0 && notMapped.isEmpty() && skipped.isEmpty();
        ui.summary(clean ? "Mass Setup Complete" : "Mass Setup Complete (with errors)", summary.toString(), !clean);
        ui.output("Mass gateway setup complete: " + totalCreated + " created, " + totalFailed + " failed"
                + (leftOut ? ". " + leftOut(totalCreated) : ""));
    }
}

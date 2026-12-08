package burp;

import java.util.List;
import java.util.Objects;

/**
 * The gateway list of the Domain Mappings tab: the selected mapping's gateways, in the mapping's own order. It follows
 * the mapping store, so it shows every change to that mapping whoever made it: the buttons beside the list, Use Selected
 * in the AWS Gateways tab, mass setup, MCP and the deletion of a gateway in AWS. A row of the list is therefore always
 * the gateway at that place in the mapping.
 *
 * Use it on the event thread, the one thread that edits mappings.
 */
final class MappingGatewayList {
    private final MappingStore mappings;
    private Runnable changed = () -> { };
    private String selected;
    private List<GatewayConfig> rows = List.of();

    MappingGatewayList(MappingStore mappings) {
        this.mappings = mappings;
        mappings.onChange(this::follow);
    }

    /** changed runs after the rows change. */
    void onChange(Runnable changed) {
        this.changed = changed;
    }

    /** Shows the gateways of host's mapping; none when host is null or has no mapping. */
    void select(String host) {
        selected = host == null ? null : MappingStore.name(host);
        follow();
    }

    /** What Add Gateway did: whether the gateway went into the mapping, and the line saying so. */
    record Addition(boolean added, String message) {}

    /**
     * Add Gateway, for host's mapping (made when there is none), through {@link MappingStore#addGateway(String,
     * GatewayConfig, Target)}. When the mapping already holds the gateway's URL nothing changes, and the message says the
     * mapping holds it, for the operator; otherwise the message is the line for the extension output.
     *
     * @throws IllegalArgumentException the store's refusal, saying why; nothing changes
     */
    Addition add(String host, GatewayConfig gateway, Target target) {
        String name = MappingStore.name(host);
        if (!mappings.addGateway(host, gateway, target)) {
            return new Addition(false, "The mapping " + name + " already holds the gateway " + gateway.getGatewayUrl()
                    + ", so it was not added again.");
        }
        return new Addition(true, "Added gateway to " + name + ": " + gateway.getGatewayUrl() + " (region: " + gateway.getRegion() + ")");
    }

    /**
     * Remove Gateway: takes the gateway shown on row out of the selected mapping. Returns it, or null when the list has
     * no such row.
     */
    GatewayConfig remove(int row) {
        if (row < 0 || row >= rows.size()) return null;
        GatewayConfig gateway = rows.get(row);
        return mappings.removeGateway(selected, gateway.getGatewayUrl()) ? gateway : null;
    }

    /**
     * Edit Weight: gives gateway, a row of the list, a new weight where it is in the selected mapping. False when the
     * mapping no longer holds it.
     */
    boolean setWeight(GatewayConfig gateway, int weight) {
        return selected != null && mappings.setWeight(selected, gateway.getGatewayUrl(), weight);
    }

    /** The gateways the list shows, in the mapping's order. */
    List<GatewayConfig> rows() {
        return rows;
    }

    /**
     * The row showing gateway's URL now, or -1 when gateway is null or the mapping no longer holds it. Selecting it again
     * after the rows change keeps the selected gateway selected wherever the change moved it, as after a weight edit.
     */
    int rowOf(GatewayConfig gateway) {
        if (gateway == null) return -1;
        for (int row = 0; row < rows.size(); row++) {
            if (rows.get(row).getGatewayUrl().equals(gateway.getGatewayUrl())) return row;
        }
        return -1;
    }

    private void follow() {
        DomainConfig mapping = mappings.find(selected);
        List<GatewayConfig> now = mapping == null ? List.of() : List.copyOf(mapping.getGateways());
        if (same(now, rows)) return;
        rows = now;
        changed.run();
    }

    // GatewayConfig equals by URL alone; a row also shows its region and weight.
    private static boolean same(List<GatewayConfig> a, List<GatewayConfig> b) {
        if (a.size() != b.size()) return false;
        for (int i = 0; i < a.size(); i++) {
            GatewayConfig x = a.get(i), y = b.get(i);
            if (!x.getGatewayUrl().equals(y.getGatewayUrl()) || !Objects.equals(x.getRegion(), y.getRegion())
                    || x.getWeight() != y.getWeight()) return false;
        }
        return true;
    }
}

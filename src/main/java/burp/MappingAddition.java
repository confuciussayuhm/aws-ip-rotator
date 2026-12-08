package burp;

import com.google.gson.JsonObject;
import java.util.List;
import java.util.function.Consumer;

/** Adds rotator gateways to the domain mapping of a target URL's host. The caller saves and displays the result. */
final class MappingAddition {
    private MappingAddition() {}

    /**
     * The mapping after an addition: its domain (the name it is kept under), how many gateways were new to it, how many
     * it holds, whether it is on, and whether it rotates now (on, with the master switch on and a gateway).
     */
    record Result(String domain, int added, int gatewayCount, boolean enabled, boolean effective) {
        /** The "mapping" object of the gateway creation result. */
        JsonObject toJson() {
            var m = new JsonObject();
            m.addProperty("domain", domain);
            m.addProperty("added", added);
            m.addProperty("gatewayCount", gatewayCount);
            m.addProperty("enabled", enabled);
            m.addProperty("effective", effective);
            return m;
        }
    }

    /**
     * A missing mapping is created, enabled. No gateway is added to a mapping that already holds a gateway from its
     * region, whether the run created it or found it: the mapping's gateway for that region stands, and a created one
     * stays in AWS for the operator to add by hand. A gateway whose URL the mapping already holds is not added again.
     * A gateway the store refuses is left out, and refused gets the store's reason; the others are still added. So
     * added counts only new gateways and gatewayCount what the mapping holds. The master switch is only read.
     */
    static Result add(MappingStore mappings, Target target, List<GatewayCreation.DeployedGateway> gateways,
            boolean masterEnabled, Consumer<String> refused) {
        DomainConfig dc = mappings.ensure(target.host());
        int before = dc.getGatewayCount();
        for (GatewayCreation.DeployedGateway g : gateways) {
            if (dc.holdsGatewayFrom(g.region())) continue;
            try {
                mappings.addGateway(dc.getDomain(), new GatewayConfig(GatewayConfig.mappingUrl(g.proxyUrl()), g.region()), target);
            } catch (IllegalArgumentException e) {
                refused.accept(e.getMessage());
            }
        }
        int count = dc.getGatewayCount();
        return new Result(dc.getDomain(), count - before, count, dc.isEnabled(), dc.isEffective(masterEnabled));
    }
}

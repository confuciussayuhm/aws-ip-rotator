package burp;

import com.google.gson.JsonObject;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Adds rotator gateways to the domain mapping of a target URL's host. The caller saves and displays the result. */
final class MappingAddition {
    private MappingAddition() {}

    /**
     * The mapping after an addition: its domain (the key it is kept under), how many gateways were new to it, how many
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
     * A missing mapping is created, enabled. A gateway whose URL the mapping already holds is not added again, and an
     * existing gateway is not added to a mapping that already holds a gateway from its region: the operator's choice
     * for that region stands. So added counts only new gateways and gatewayCount what the mapping holds. The master
     * switch is only read.
     */
    static Result add(Map<String, DomainConfig> domains, String targetUrl, List<GatewayCreation.DeployedGateway> gateways,
            boolean masterEnabled) {
        String host = URI.create(targetUrl).getHost();
        var existing = DomainConfig.find(domains, host);
        String key = existing != null ? existing.getKey() : host.toLowerCase(Locale.ROOT);
        DomainConfig dc = domains.computeIfAbsent(key, DomainConfig::new);
        int before = dc.getGatewayCount();
        for (GatewayCreation.DeployedGateway g : gateways) {
            if (g.existing() && holdsRegion(dc, g.region())) continue;
            dc.addGateway(new GatewayConfig(GatewayConfig.mappingUrl(g.proxyUrl()), g.region()));
        }
        int count = dc.getGatewayCount();
        return new Result(key, count - before, count, dc.isEnabled(), dc.isEffective(masterEnabled));
    }

    private static boolean holdsRegion(DomainConfig dc, String region) {
        return dc.getGateways().stream().anyMatch(held -> region.equals(held.getRegion()));
    }
}

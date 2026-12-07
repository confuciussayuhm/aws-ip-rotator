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
     * A missing mapping is created, enabled. A gateway whose URL the mapping already holds is not added again, so
     * "added" counts only new gateways and "gatewayCount" what the mapping holds. The master switch is only read.
     */
    static JsonObject add(Map<String, DomainConfig> domains, String targetUrl, List<GatewayCreation.Created> gateways,
            boolean masterEnabled) {
        String host = URI.create(targetUrl).getHost();
        String key = domains.keySet().stream().filter(k -> k.equalsIgnoreCase(host)).findFirst()
                .orElse(host.toLowerCase(Locale.ROOT));
        DomainConfig dc = domains.computeIfAbsent(key, DomainConfig::new);
        int before = dc.getGatewayCount();
        for (GatewayCreation.Created g : gateways) {
            String proxyUrl = g.proxyUrl().endsWith("/") ? g.proxyUrl().substring(0, g.proxyUrl().length() - 1) : g.proxyUrl();
            dc.addGateway(new GatewayConfig(proxyUrl, g.region()));
        }
        var m = new JsonObject();
        m.addProperty("domain", key);
        m.addProperty("added", dc.getGatewayCount() - before);
        m.addProperty("gatewayCount", dc.getGatewayCount());
        m.addProperty("enabled", dc.isEnabled());
        m.addProperty("effective", dc.isEffective(masterEnabled));
        return m;
    }
}

package burp;

import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Takes a deleted REST API's gateways out of the domain mappings, so no mapping keeps routing to an API that no longer
 * exists. Every path that deletes a gateway in AWS runs it once AWS accepted the deletion. The caller saves and
 * displays the result.
 */
final class MappingRemoval {
    private MappingRemoval() {}

    /** A mapping the removal changed: its domain, how many gateways it lost, how many it holds, whether it rotates now. */
    record Result(String domain, int removed, int gatewayCount, boolean effective) {
        /** One entry of the "mappings" array of a gateway deletion result. */
        JsonObject toJson() {
            var m = new JsonObject();
            m.addProperty("domain", domain);
            m.addProperty("removed", removed);
            m.addProperty("gatewayCount", gatewayCount);
            m.addProperty("effective", effective);
            return m;
        }
    }

    /** Whether any mapping holds a gateway of the REST API. */
    static boolean uses(Map<String, DomainConfig> domains, GatewayCleanup.Resource api) {
        return domains.values().stream().anyMatch(domain -> domain.getGateways().stream().anyMatch(g -> belongsTo(g, api)));
    }

    /** Removes every gateway of the REST API from every mapping. One result per mapping that changed. */
    static List<Result> remove(Map<String, DomainConfig> domains, GatewayCleanup.Resource api, boolean masterEnabled) {
        List<Result> changed = new ArrayList<>();
        for (DomainConfig dc : domains.values()) {
            int removed = 0;
            for (GatewayConfig g : dc.getGateways()) {
                if (belongsTo(g, api)) {
                    dc.removeGateway(g);
                    removed++;
                }
            }
            if (removed > 0) changed.add(new Result(dc.getDomain(), removed, dc.getGatewayCount(), dc.isEffective(masterEnabled)));
        }
        return changed;
    }

    private static boolean belongsTo(GatewayConfig gateway, GatewayCleanup.Resource api) {
        String prefix = api.id() + ".execute-api." + api.region() + ".";
        String host = gateway.host();
        return host != null && host.regionMatches(true, 0, prefix, 0, prefix.length());
    }
}

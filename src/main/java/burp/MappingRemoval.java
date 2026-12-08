package burp;

import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.List;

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
    static boolean uses(MappingStore domains, GatewayCleanup.Resource api) {
        return domains.all().stream().anyMatch(domain -> domain.getGateways().stream().anyMatch(g -> belongsTo(g, api)));
    }

    /** Removes every gateway of the REST API from every mapping. One result per mapping that changed. */
    static List<Result> remove(MappingStore domains, GatewayCleanup.Resource api, boolean masterEnabled) {
        List<Result> changed = new ArrayList<>();
        for (DomainConfig dc : domains.all()) {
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

    /**
     * Takes the REST API's gateways out of every mapping when targetUrl, the target AWS lists for it, has a path. A
     * mapping sends every path of its host through each of its gateways, so one made for a path would send requests to
     * that path's subtree; the store refuses them, but a project saved earlier can still hold one, and a saved gateway
     * has no target until the rotator reads it from AWS. Returns one line per mapping changed, naming the gateway and its
     * path, for the log; none when targetUrl has no path or is no HTTP(S) URL. The caller saves and displays the mappings.
     */
    static List<String> removeMadeForAPath(MappingStore domains, GatewayCleanup.Resource api, String targetUrl) {
        Target target;
        try {
            target = Target.parseBackend(targetUrl);
        } catch (IllegalArgumentException e) {
            return List.of();
        }
        if (!target.hasPath()) return List.of();
        List<String> log = new ArrayList<>();
        for (Result m : remove(domains, api, false)) {
            log.add("Removed REST API " + api.id() + " in " + api.region() + " from mapping " + m.domain()
                    + ": it was made for the path " + target.rawPath() + " of " + target.withoutPath().url()
                    + ", and a mapping sends every path of its host through each of its gateways. Update Gateway to "
                    + target.withoutPath().url() + " to use it again.");
        }
        return log;
    }

    private static boolean belongsTo(GatewayConfig gateway, GatewayCleanup.Resource api) {
        String prefix = api.id() + ".execute-api." + api.region() + ".";
        String host = gateway.host();
        return host != null && host.regionMatches(true, 0, prefix, 0, prefix.length());
    }
}

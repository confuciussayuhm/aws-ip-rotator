package burp;

import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.List;

/**
 * Takes a REST API's gateways out of the domain mappings they no longer serve: every mapping once AWS deleted the API,
 * or read it as made for a path, and every mapping for another host once Update Gateway pointed it at a new host.
 * Every path that deletes a gateway in AWS runs the removal once AWS accepted the deletion. The caller saves and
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
    static boolean uses(MappingStore mappings, GatewayCleanup.Resource api) {
        return mappings.all().stream().anyMatch(mapping -> mapping.holdsGatewayOf(api));
    }

    /** Removes every gateway of the REST API from every mapping. One result per mapping that changed. */
    static List<Result> remove(MappingStore mappings, GatewayCleanup.Resource api, boolean masterEnabled) {
        List<Result> changed = new ArrayList<>();
        for (DomainConfig dc : mappings.all()) {
            int removed = mappings.removeGatewaysOf(dc.getDomain(), api);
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
    static List<String> removeMadeForAPath(MappingStore mappings, GatewayCleanup.Resource api, String targetUrl) {
        Target target;
        try {
            target = Target.parseBackend(targetUrl);
        } catch (IllegalArgumentException e) {
            return List.of();
        }
        if (!target.hasPath()) return List.of();
        List<String> log = new ArrayList<>();
        for (Result m : remove(mappings, api, false)) {
            log.add("Removed REST API " + api.id() + " in " + api.region() + " from mapping " + m.domain()
                    + ": it was made for " + target.pathAndWhy() + ". Update Gateway to " + target.withoutPath().url()
                    + " to use it again.");
        }
        return log;
    }

    /**
     * After Update Gateway pointed api at target, a host other than the one of previousTarget, the target it had: takes
     * the API's gateways out of every mapping for a host other than target's. A mapping sends its host's requests through
     * each of its gateways, and this one now sends them to target's host. Returns one line per mapping changed, for the
     * log; none when the host stayed the same. The caller saves and displays the mappings.
     */
    static List<String> removeFromOtherHosts(MappingStore mappings, GatewayCleanup.Resource api, String previousTarget,
                                             Target target) {
        String host = MappingStore.name(target.host());
        try {
            if (previousTarget != null && MappingStore.name(Target.parseBackend(previousTarget).host()).equals(host)) return List.of();
        } catch (IllegalArgumentException e) {
            // A previous target the parser refuses names no host to keep; treat it as another host.
        }
        List<String> log = new ArrayList<>();
        for (DomainConfig dc : mappings.all()) {
            if (MappingStore.name(dc.getDomain()).equals(host) || mappings.removeGatewaysOf(dc.getDomain(), api) == 0) continue;
            log.add("Removed REST API " + api.id() + " in " + api.region() + " from mapping " + dc.getDomain()
                    + ": Update Gateway pointed it at " + target.url() + ", so it would send " + dc.getDomain()
                    + "'s requests to another host.");
        }
        return log;
    }
}

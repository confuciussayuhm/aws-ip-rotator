package burp;

import com.google.gson.JsonArray;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * What the domain mappings do when AWS tells the rotator a gateway is gone, or was made for a path, or when Update
 * Gateway points one at another host: it comes out of every mapping it no longer serves, each changed mapping shows its
 * new gateway count, a log line names each change, and the mappings are saved with the project. Call it on the event
 * thread, the one thread that edits mappings.
 */
final class MappingUpdates {
    private final MappingStore mappings;
    private final BooleanSupplier masterEnabled;
    private final Consumer<DomainConfig> show;
    private final Runnable save;
    private final Consumer<String> log;

    /**
     * show puts a mapping's gateway count in the Domain Mappings table; save saves every mapping with the project; log
     * takes a line for the extension output.
     */
    MappingUpdates(MappingStore mappings, BooleanSupplier masterEnabled, Consumer<DomainConfig> show, Runnable save,
                   Consumer<String> log) {
        this.mappings = mappings;
        this.masterEnabled = masterEnabled;
        this.show = show;
        this.save = save;
        this.log = log;
    }

    /**
     * After AWS deleted api, from Delete Gateway in the AWS Gateways table or from delete_aws_gateways: a mapping must
     * not keep routing to an API that no longer exists. Returns each changed mapping as the MCP cleanup result lists it.
     */
    JsonArray deleted(GatewayCleanup.Resource api) {
        var changed = new JsonArray();
        for (MappingRemoval.Result m : MappingRemoval.remove(mappings, api, masterEnabled.getAsBoolean())) {
            DomainConfig mapping = mappings.find(m.domain());
            if (mapping != null) show.accept(mapping);
            log.accept("Removed deleted REST API " + api.id() + " in " + api.region() + " from mapping " + m.domain());
            changed.add(m.toJson());
        }
        if (!changed.isEmpty()) save.run();
        return changed;
    }

    /**
     * After the rotator read api's target from AWS, by any route: a gateway made for a path of its host leaves every
     * mapping that held it, with one log line per mapping naming the gateway and its path. A saved project can hold one
     * from before the store refused them, and a saved gateway has no target until the rotator reads it.
     */
    void targetRead(GatewayCleanup.Resource api, String targetUrl) {
        report(MappingRemoval.removeMadeForAPath(mappings, api, targetUrl));
    }

    /**
     * After Update Gateway pointed api at target, from previousTarget: when the host changed, or previousTarget is null
     * because it named no host, the gateway leaves every mapping for another host, with one log line per mapping, since
     * it would send that host's requests to target's. Returns those lines.
     */
    List<String> retargeted(GatewayCleanup.Resource api, Target previousTarget, Target target) {
        List<String> lines = MappingRemoval.removeFromOtherHosts(mappings, api, previousTarget, target);
        report(lines);
        return lines;
    }

    private void report(List<String> lines) {
        if (lines.isEmpty()) return;
        lines.forEach(log);
        mappings.all().forEach(show);
        save.run();
    }
}

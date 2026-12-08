package burp;

import com.google.gson.Gson;
import java.util.Comparator;
import java.util.Map;
import java.util.function.BooleanSupplier;

final class MappingAccess {
    private record Entry(String domain, boolean enabled, boolean effective, int gatewayCount) {}
    private record Result(String domain, boolean enabled, boolean effective, String status) {}
    private static final Gson JSON = new Gson();
    private final MappingStore mappings;
    private final BooleanSupplier master;
    private final MappingTableModel table;

    MappingAccess(MappingStore mappings, BooleanSupplier master, MappingTableModel table) {
        this.mappings = mappings;
        this.master = master;
        this.table = table;
    }

    String snapshot(BooleanSupplier active) {
        return UiCall.run(() -> {
            requireAccess(active);
            boolean masterEnabled = master.getAsBoolean();
            var entries = mappings.all().stream().map(d -> new Entry(d.getDomain(), d.isEnabled(), d.isEffective(masterEnabled), d.getGatewayCount()))
                    .sorted(Comparator.comparing(Entry::domain)).toList();
            return JSON.toJson(Map.of("masterEnabled", masterEnabled, "mappings", entries));
        });
    }

    String set(String name, boolean enabled, BooleanSupplier active) {
        return UiCall.run(() -> {
            requireAccess(active);
            DomainConfig domain = mappings.find(name);
            if (domain == null) throw new IllegalStateException("Domain mapping not found. Refresh the mapping list.");
            String status = "UNCHANGED";
            if (domain.isEnabled() != enabled) {
                table.setEnabled(domain, enabled);
                status = "APPLIED";
            }
            return JSON.toJson(new Result(domain.getDomain(), domain.isEnabled(), domain.isEffective(master.getAsBoolean()), status));
        });
    }

    java.util.List<GatewayProbe.Gateway> gateways(String name, BooleanSupplier active) {
        return UiCall.run(() -> {
            requireAccess(active);
            DomainConfig domain = mappings.find(name);
            if (domain == null) throw new IllegalStateException("Domain mapping not found. Refresh the mapping list.");
            return GatewayProbe.fromMapping(domain.getGateways());
        });
    }

    private static void requireAccess(BooleanSupplier active) {
        if (!active.getAsBoolean()) throw new IllegalStateException("Enable mapping access in the rotator Domain Mappings tab.");
    }
}

package burp;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Configuration for a domain with multiple AWS IP Rotator gateways and rotation strategy
 */
public class DomainConfig {
    public enum RotationStrategy {
        ROUND_ROBIN("Round Robin - Cycle through gateways sequentially"),
        RANDOM("Random - Pick a random gateway each time"),
        WEIGHTED("Weighted Random - Prefer gateways based on weight");

        private final String description;

        RotationStrategy(String description) {
            this.description = description;
        }

        public String getDescription() {
            return description;
        }

        @Override
        public String toString() {
            return name().replace('_', ' ');
        }
    }

    private final String domain;
    private volatile boolean enabled = true;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isEffective(boolean masterEnabled) { return masterEnabled && enabled && !gateways.isEmpty(); }
    // Edited on Swing's event thread (UI, MCP, project load) while Burp's request threads read it: a copy-on-write list
    // gives readers a consistent snapshot without locking, and edits never fail a request in flight.
    private final CopyOnWriteArrayList<GatewayConfig> gateways;
    private volatile RotationStrategy strategy;
    private final AtomicInteger roundRobinIndex;
    private final Random random;

    public DomainConfig(String domain) {
        this.domain = domain;
        this.gateways = new CopyOnWriteArrayList<>();
        this.strategy = RotationStrategy.ROUND_ROBIN;
        this.roundRobinIndex = new AtomicInteger(0);
        this.random = new Random();
    }

    public String getDomain() {
        return domain;
    }

    /** A snapshot of the gateways: later edits of the mapping don't change it. */
    public List<GatewayConfig> getGateways() {
        return new ArrayList<>(gateways);
    }

    /**
     * False when the mapping already holds the gateway's URL. Only the store holds an admission, so a gateway enters a
     * mapping only through {@link MappingStore#addGateway(String, GatewayConfig, Target)} and its refusals.
     */
    boolean addGateway(GatewayConfig gateway, MappingStore.Admission admission) {
        Objects.requireNonNull(admission, "admission");
        return gateways.addIfAbsent(gateway);
    }

    /**
     * Gives the gateway with this URL a new weight, in the same place in the list. False when the mapping holds no
     * gateway with the URL. Outside tests, through MappingStore.
     */
    boolean setWeight(String gatewayUrl, int weight) {
        boolean[] found = {false};
        gateways.replaceAll(g -> {
            if (!g.getGatewayUrl().equals(gatewayUrl)) return g;
            found[0] = true;
            return new GatewayConfig(g.getGatewayUrl(), g.getRegion(), weight);
        });
        return found[0];
    }

    /** Takes out the gateway with this URL. False when the mapping holds none. Outside tests, through MappingStore. */
    boolean removeGateway(String gatewayUrl) {
        return gateways.removeIf(g -> g.getGatewayUrl().equals(gatewayUrl));
    }

    public void clearGateways() {
        gateways.clear();
    }

    public int getGatewayCount() {
        return gateways.size();
    }

    /** Whether the mapping holds a gateway of the REST API ({@link GatewayConfig#belongsTo}). */
    boolean holdsGatewayOf(GatewayCleanup.Resource api) {
        return gateways.stream().anyMatch(g -> g.belongsTo(api));
    }

    /**
     * Removes every gateway of the REST API ({@link GatewayConfig#belongsTo}) and returns how many it removed. Outside
     * tests, through MappingStore.
     */
    int removeGatewaysOf(GatewayCleanup.Resource api) {
        int before = gateways.size();
        gateways.removeIf(g -> g.belongsTo(api));
        return before - gateways.size();
    }

    /** Whether the mapping holds a gateway from region, by each gateway's {@link GatewayConfig#knownRegion()}. */
    boolean holdsGatewayFrom(String region) {
        return gateways.stream().anyMatch(g -> region.equals(g.knownRegion()));
    }

    public RotationStrategy getStrategy() {
        return strategy;
    }

    public void setStrategy(RotationStrategy strategy) {
        this.strategy = strategy;
    }

    /**
     * Picks a gateway from {@code gateways}, a snapshot taken with {@link #getGateways()}, by this mapping's strategy,
     * skipping those in {@code tried}. Returns null when none is left.
     */
    public GatewayConfig chooseGateway(List<GatewayConfig> gateways, Collection<GatewayConfig> tried) {
        List<GatewayConfig> candidates = new ArrayList<>();
        for (GatewayConfig gateway : gateways) {
            if (gateway != null && !tried.contains(gateway)) candidates.add(gateway);
        }
        if (candidates.isEmpty()) return null;
        switch (strategy) {
            case RANDOM:
                return candidates.get(random.nextInt(candidates.size()));
            case WEIGHTED:
                return weightedRandom(candidates);
            case ROUND_ROBIN:
            default:
                // Walk on from the strategy's next position, so a retry takes the next untried gateway in turn.
                int start = Math.floorMod(roundRobinIndex.getAndIncrement(), gateways.size());
                for (int i = 0; i < gateways.size(); i++) {
                    GatewayConfig gateway = gateways.get((start + i) % gateways.size());
                    if (gateway != null && !tried.contains(gateway)) return gateway;
                }
                return candidates.get(0);
        }
    }

    private GatewayConfig weightedRandom(List<GatewayConfig> candidates) {
        int totalWeight = candidates.stream().mapToInt(GatewayConfig::getWeight).sum();
        int randomValue = random.nextInt(totalWeight);
        int cumulativeWeight = 0;
        for (GatewayConfig gateway : candidates) {
            cumulativeWeight += gateway.getWeight();
            if (randomValue < cumulativeWeight) return gateway;
        }
        return candidates.get(0);
    }

    /**
     * Get summary of this domain configuration
     */
    public String getSummary() {
        return String.format("%s (%d gateway%s, %s)",
                domain,
                gateways.size(),
                gateways.size() == 1 ? "" : "s",
                strategy.toString());
    }
}

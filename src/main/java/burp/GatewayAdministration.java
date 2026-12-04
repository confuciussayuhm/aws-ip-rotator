package burp;

import java.time.Duration;

public final class GatewayAdministration implements GatewayAdministrationMBean {
    static final String OBJECT_NAME = "burp.rotator:type=GatewayAdministration,version=1";
    private record Session(GatewayInventory inventory, GatewayCleanup cleanup, GatewayCreation creation) {}
    private volatile Session session;
    private volatile MappingAccess mappings;
    private volatile GatewayProbe probe;

    void setMappingAccess(MappingAccess access) { mappings = access; }
    void setProbe(GatewayProbe probe) { this.probe = probe; }

    /** A domain's gateways need mapping access; explicit gateway URLs need MCP administration. */
    public String testGateways(String domain, String[] gatewayUrls, String method, String path, String[] headers, int timeoutSeconds) {
        GatewayProbe current = probe;
        if (current == null) throw new IllegalStateException("Gateway testing is unavailable in this Burp session.");
        var extra = GatewayProbe.parseHeaders(headers);
        boolean byDomain = domain != null && !domain.isEmpty();
        boolean byUrl = gatewayUrls != null && gatewayUrls.length > 0;
        if (byDomain == byUrl) throw new IllegalArgumentException(GatewayProbe.SELECTION);
        if (byDomain) {
            var access = mappingAccess();
            return current.run(domain, access.gateways(domain, () -> mappings == access), method, path, extra, timeoutSeconds);
        }
        active();
        return current.run(null, GatewayProbe.parse(gatewayUrls), method, path, extra, timeoutSeconds);
    }

    private MappingAccess mappingAccess() {
        MappingAccess current = mappings;
        if (current == null) throw new IllegalStateException("Enable mapping access in the rotator Domain Mappings tab.");
        return current;
    }

    public String mappingStates() {
        var current = mappingAccess();
        return current.snapshot(() -> mappings == current);
    }

    public String setMappingState(String domain, boolean enabled) {
        var current = mappingAccess();
        return current.set(domain, enabled, () -> mappings == current);
    }

    boolean hasMappingAccess() { return mappings != null; }

    void enable(GatewayInventory inventory, GatewayCleanup cleanup, GatewayCreation creation) {
        session = new Session(inventory, cleanup, creation);
    }
    public String createGateways(String targetUrl, String stageName, String[] regions, boolean addToDomainMapping) {
        Session current = active();
        return current.creation().create(targetUrl, stageName, regions, addToDomainMapping, () -> session == current);
    }
    public String creationProgress(int waitSeconds) {
        return active().creation().progress(waitSeconds);
    }
    void disable() { session = null; }

    private Session active() {
        Session current = session;
        if (current == null) throw new IllegalStateException("Connect to AWS and enable MCP administration in the rotator's AWS Configuration tab.");
        return current;
    }

    public String regions() { return active().inventory().regions(); }
    public String list(String region, String kind, String position, String targetUrl) {
        return active().inventory().list(region, kind, position, targetUrl);
    }
    public String rotatorGateways(String[] regions, String targetUrl) {
        return active().inventory().rotators(regions, targetUrl, Duration.ofSeconds(ProgressJob.MAX_WAIT_SECONDS));
    }
    public String deleteGateways(String[] regions, String[] apiIds) {
        Session current = active();
        return current.cleanup().delete(regions, apiIds, () -> session == current);
    }
    public String deletionProgress(int waitSeconds) {
        return active().cleanup().progress(waitSeconds);
    }
}

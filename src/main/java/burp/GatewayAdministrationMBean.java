package burp;

public interface GatewayAdministrationMBean {
    String mappingStates();
    String setMappingState(String domain, boolean enabled);
    String regions();
    String list(String region, String kind, String position, String targetUrl);
    String rotatorGateways(String[] regions, String targetUrl);
    String deleteGateways(String[] regions, String[] apiIds);
    String deletionProgress(int waitSeconds);
    String createGateways(String targetUrl, String stageName, String[] regions, boolean addToDomainMapping);
    String creationProgress(int waitSeconds);
    String testGateways(String domain, String[] gatewayUrls, String method, String path, String[] headers, int timeoutSeconds);
}

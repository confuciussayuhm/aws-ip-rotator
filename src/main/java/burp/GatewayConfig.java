package burp;

import java.net.URI;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Configuration for a single AWS IP Rotator gateway
 */
public class GatewayConfig {
    /**
     * An API Gateway REST API stage URL, as the rotator creates them:
     * https://&lt;api-id&gt;.execute-api.&lt;region&gt;.amazonaws.com[.cn]/&lt;stage&gt;[/]. Group 1 is the api id, group 2 the region.
     */
    static final Pattern STAGE_URL = Pattern.compile(
            "https://([a-z0-9]{1,32})\\.execute-api\\.([a-z0-9]+(?:-[a-z0-9]+)*)\\.amazonaws\\.com(?:\\.cn)?/[A-Za-z0-9_-]{1,128}/?");

    /** The REST API id in an execute-api stage URL, or null for any other URL. */
    static String apiId(String gatewayUrl) {
        if (gatewayUrl == null) return null;
        Matcher m = STAGE_URL.matcher(gatewayUrl);
        return m.matches() ? m.group(1) : null;
    }

    /**
     * A request path put under a stage: the stage (a gateway URL, or its path), one slash, then the request path without
     * its leading slash. The rotator's handler and the gateway test both build what they send this way.
     */
    static String underStage(String stage, String requestPath) {
        String base = stage.endsWith("/") ? stage : stage + "/";
        return base + (requestPath.startsWith("/") ? requestPath.substring(1) : requestPath);
    }

    /** The gateway URL a mapping keeps for a gateway's proxy URL (its stage URL, as AWS reports it): no trailing slash. */
    static String mappingUrl(String proxyUrl) {
        return proxyUrl.endsWith("/") ? proxyUrl.substring(0, proxyUrl.length() - 1) : proxyUrl;
    }

    private final String gatewayUrl;
    private final String region;
    private final int weight;
    // Parsed once: the rotator's handler reads them on every request.
    private final String apiId;
    private final String host;

    public GatewayConfig(String gatewayUrl, String region) {
        this(gatewayUrl, region, 100);
    }

    public GatewayConfig(String gatewayUrl, String region, int weight) {
        this.gatewayUrl = gatewayUrl;
        this.region = region;
        this.weight = Math.max(1, Math.min(100, weight)); // Clamp between 1-100
        this.apiId = apiId(gatewayUrl);
        this.host = hostOf(gatewayUrl);
    }

    private static String hostOf(String url) {
        try {
            return url == null ? null : URI.create(url).getHost();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    public String getGatewayUrl() {
        return gatewayUrl;
    }

    public String getRegion() {
        return region;
    }

    /**
     * The region the gateway serves: its stored region, or when none is stored, the region its execute-api stage URL
     * ({@link #STAGE_URL}) names. Null when neither says.
     */
    String knownRegion() {
        if (region != null && !region.isBlank()) return region;
        Matcher m = gatewayUrl == null ? null : STAGE_URL.matcher(gatewayUrl);
        return m != null && m.matches() ? m.group(2) : null;
    }

    public int getWeight() {
        return weight;
    }

    /** The gateway as an operator recognises it: its REST API id (or its URL, for any other URL) and its region. */
    String label() {
        return (apiId != null ? apiId : gatewayUrl) + " (" + (region == null || region.isBlank() ? "region unknown" : region) + ")";
    }

    /** Whether the URL is an API Gateway stage URL ({@link #STAGE_URL}), so every answer through it names a request id. */
    boolean isExecuteApiStage() {
        return apiId != null;
    }

    /** The host of the gateway URL, or null when the URL has none. */
    String host() {
        return host;
    }

    /** Whether the gateway is a stage of the REST API: its host is the API's execute-api host in the API's region. */
    boolean belongsTo(GatewayCleanup.Resource api) {
        String prefix = api.id() + ".execute-api." + api.region() + ".";
        return host != null && host.regionMatches(true, 0, prefix, 0, prefix.length());
    }

    @Override
    public String toString() {
        return String.format("%s (%s, weight: %d%%)", gatewayUrl, region, weight);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        GatewayConfig that = (GatewayConfig) o;
        return gatewayUrl.equals(that.gatewayUrl);
    }

    @Override
    public int hashCode() {
        return gatewayUrl.hashCode();
    }
}

package burp;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.auth.credentials.ProfileCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.*;

import java.net.URI;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiConsumer;

/**
 * AWS IP Rotator Manager - Handles AWS API Gateway operations for creating rotating IP proxies
 */
public class AwsIpRotatorManager {
    private ApiGatewayClient client;
    private Region region;
    private String lastError;

    /** An inventory of this connection's account, which tells targetReads each gateway target it reads. */
    public GatewayInventory inventory(GatewayInventory.TargetReads targetReads) {
        ApiGatewayClient initialized = client;
        if (initialized == null) throw new IllegalStateException("AWS client not initialized");
        var config = initialized.serviceClientConfiguration();
        return new GatewayInventory(config.region(), config.credentialsProvider(), targetReads);
    }

    RegionalGatewayCleanup cleanupBackend() {
        return new RegionalGatewayCleanup(region, client.serviceClientConfiguration().credentialsProvider());
    }

    /**
     * Initialize with default credentials provider (uses AWS credentials from environment/config)
     */
    public boolean initializeWithDefaultCredentials(String regionName) {
        try {
            this.region = Region.of(regionName != null ? regionName : "us-east-1");
            this.client = ApiGatewayClient.builder()
                    .region(this.region)
                    .credentialsProvider(DefaultCredentialsProvider.create())
                    .build();

            // Test credentials by calling get_account
            client.getAccount();
            return true;
        } catch (Exception e) {
            lastError = "Failed to initialize with default credentials: " + e.getMessage();
            return false;
        }
    }

    /**
     * Initialize with AWS profile
     */
    public boolean initializeWithProfile(String profileName, String regionName) {
        try {
            this.region = Region.of(regionName != null ? regionName : "us-east-1");
            this.client = ApiGatewayClient.builder()
                    .region(this.region)
                    .credentialsProvider(ProfileCredentialsProvider.create(profileName))
                    .build();

            // Test credentials
            client.getAccount();
            return true;
        } catch (Exception e) {
            lastError = "Failed to initialize with profile: " + e.getMessage();
            return false;
        }
    }

    /**
     * Initialize with explicit AWS credentials
     */
    public boolean initializeWithCredentials(String accessKey, String secretKey, String regionName) {
        try {
            this.region = Region.of(regionName != null ? regionName : "us-east-1");
            AwsCredentials credentials = AwsBasicCredentials.create(accessKey, secretKey);
            this.client = ApiGatewayClient.builder()
                    .region(this.region)
                    .credentialsProvider(StaticCredentialsProvider.create(credentials))
                    .build();

            // Test credentials
            client.getAccount();
            return true;
        } catch (Exception e) {
            lastError = "Failed to initialize with credentials: " + e.getMessage();
            return false;
        }
    }

    /**
     * The REST API name this extension gives a gateway for targetUrl ({@link Target#gatewayName}). Every way of making a
     * gateway parses its target first, so text that is no target is refused here, before AWS is asked to import an API
     * under a name that says nothing about where it sends requests.
     *
     * @throws IllegalArgumentException with {@link Target#INVALID} when targetUrl is no target
     */
    static String gatewayName(String targetUrl) {
        return Target.parse(targetUrl).gatewayName();
    }

    private String getSwaggerTemplate(String targetUrl) {
        // Remove trailing slash
        if (targetUrl.endsWith("/")) {
            targetUrl = targetUrl.substring(0, targetUrl.length() - 1);
        }

        String title = gatewayName(targetUrl);
        String versionDate = DateTimeFormatter.ISO_INSTANT.format(Instant.now());

        return String.format("""
        {
          "swagger": "2.0",
          "info": {
            "version": "%s",
            "title": "%s"
          },
          "basePath": "/",
          "schemes": [
            "https"
          ],
          "paths": {
            "/": {
              "get": {
                "parameters": [
                  {
                    "name": "proxy",
                    "in": "path",
                    "required": true,
                    "type": "string"
                  },
                  {
                    "name": "X-My-X-Forwarded-For",
                    "in": "header",
                    "required": false,
                    "type": "string"
                  }
                ],
                "responses": {},
                "x-amazon-apigateway-integration": {
                  "uri": "%s/",
                  "responses": {
                    "default": {
                      "statusCode": "200"
                    }
                  },
                  "requestParameters": {
                    "integration.request.path.proxy": "method.request.path.proxy",
                    "integration.request.header.X-Forwarded-For": "method.request.header.X-My-X-Forwarded-For"
                  },
                  "passthroughBehavior": "when_no_match",
                  "httpMethod": "ANY",
                  "cacheNamespace": "irx7tm",
                  "cacheKeyParameters": [
                    "method.request.path.proxy"
                  ],
                  "type": "http_proxy"
                }
              }
            },
            "/{proxy+}": {
              "x-amazon-apigateway-any-method": {
                "produces": [
                  "application/json"
                ],
                "parameters": [
                  {
                    "name": "proxy",
                    "in": "path",
                    "required": true,
                    "type": "string"
                  },
                  {
                    "name": "X-My-X-Forwarded-For",
                    "in": "header",
                    "required": false,
                    "type": "string"
                  }
                ],
                "responses": {},
                "x-amazon-apigateway-integration": {
                  "uri": "%s/{proxy}",
                  "responses": {
                    "default": {
                      "statusCode": "200"
                    }
                  },
                  "requestParameters": {
                    "integration.request.path.proxy": "method.request.path.proxy",
                    "integration.request.header.X-Forwarded-For": "method.request.header.X-My-X-Forwarded-For"
                  },
                  "passthroughBehavior": "when_no_match",
                  "httpMethod": "ANY",
                  "cacheNamespace": "irx7tm",
                  "cacheKeyParameters": [
                    "method.request.path.proxy"
                  ],
                  "type": "http_proxy"
                }
              }
            }
          }
        }
        """, versionDate, title, targetUrl, targetUrl);
    }

    /**
     * Create a new AWS IP Rotator gateway in the current region
     */
    public AwsIpRotatorGateway createGateway(String targetUrl) {
        return createGatewayInRegion(targetUrl, region.id());
    }

    /**
     * Create a new AWS IP Rotator gateway in a specific region with default stage name
     * This creates a temporary client for the specified region to create the gateway
     */
    public AwsIpRotatorGateway createGatewayInRegion(String targetUrl, String regionName) {
        return createGatewayInRegion(targetUrl, regionName, "v1");
    }

    /**
     * Create a new AWS IP Rotator gateway in a specific region with custom stage name
     * This creates a temporary client for the specified region to create the gateway
     */
    public AwsIpRotatorGateway createGatewayInRegion(String targetUrl, String regionName, String stageName) {
        try {
            return createGatewayInRegionOrThrow(targetUrl, regionName, stageName);
        } catch (Exception e) {
            lastError = "Failed to create gateway in region " + regionName + ": " + e.getMessage();
            return null;
        }
    }

    /** Thrown when the REST API was imported but its stage could not be deployed; the API still exists. */
    static final class UndeployedGatewayException extends Exception {
        final String apiId;
        UndeployedGatewayException(String apiId, Exception cause) { super(cause.getMessage(), cause); this.apiId = apiId; }
    }

    /**
     * Same as {@link #createGatewayInRegion(String, String, String)} but reports the failure to the caller
     * instead of the shared {@code lastError} field, so parallel callers each see their own cause.
     */
    public AwsIpRotatorGateway createGatewayInRegionOrThrow(String targetUrl, String regionName, String stageName) throws Exception {
        if (client == null) throw new IllegalStateException("Client not initialized");
        Region targetRegion = Region.of(regionName);
        // Uses the same credentials provider as the main client
        try (ApiGatewayClient tempClient = ApiGatewayClient.builder()
                .region(targetRegion)
                .credentialsProvider(client.serviceClientConfiguration().credentialsProvider())
                .build()) {

            String template = getSwaggerTemplate(targetUrl);

            Map<String, String> parameters = new HashMap<>();
            parameters.put("endpointConfigurationTypes", "REGIONAL");

            ImportRestApiRequest request = ImportRestApiRequest.builder()
                    .parameters(parameters)
                    .body(software.amazon.awssdk.core.SdkBytes.fromUtf8String(template))
                    .build();

            ImportRestApiResponse response = tempClient.importRestApi(request);
            String apiId = response.id();

            // Create deployment with custom stage name
            CreateDeploymentRequest deployRequest = CreateDeploymentRequest.builder()
                    .restApiId(apiId)
                    .stageName(stageName)
                    .stageDescription("AWS IP Rotator")
                    .description("AWS IP Rotator Production Deployment")
                    .build();

            try {
                tempClient.createDeployment(deployRequest);
            } catch (Exception e) {
                throw new UndeployedGatewayException(apiId, e);
            }

            // Build the proxy URL with custom stage name
            String proxyUrl = String.format("https://%s.execute-api.%s.amazonaws.com/%s/",
                    apiId, targetRegion.id(), stageName);

            return new AwsIpRotatorGateway(
                    apiId,
                    response.name(),
                    response.createdDate(),
                    targetUrl,
                    proxyUrl,
                    targetRegion.id()
            );
        }
    }

    /**
     * Get the stage name for an API (returns the first deployed stage or "v1" as default)
     */
    private String getStageName(ApiGatewayClient client, String apiId) {
        try {
            GetStagesRequest request = GetStagesRequest.builder()
                    .restApiId(apiId)
                    .build();
            GetStagesResponse response = client.getStages(request);

            if (response.item() != null && !response.item().isEmpty()) {
                // Return the first stage name
                return response.item().get(0).stageName();
            }
        } catch (Exception e) {
            // If we can't get stages, default to "v1"
        }
        return "v1"; // Default stage name
    }

    /**
     * List all AWS IP Rotator gateways in the current region
     */
    public List<AwsIpRotatorGateway> listGateways() {
        List<AwsIpRotatorGateway> gateways = new ArrayList<>();
        try {
            GetRestApisRequest request = GetRestApisRequest.builder().build();
            GetRestApisResponse response = client.getRestApis(request);

            for (RestApi api : response.items()) {
                try {
                    String apiId = api.id();
                    String targetUrl = getIntegrationUri(apiId);
                    if (targetUrl != null) {
                        String stageName = getStageName(client, apiId);
                        String proxyUrl = String.format("https://%s.execute-api.%s.amazonaws.com/%s/",
                                apiId, region.id(), stageName);

                        gateways.add(new AwsIpRotatorGateway(
                                apiId,
                                api.name(),
                                api.createdDate(),
                                targetUrl,
                                proxyUrl,
                                region.id()
                        ));
                    }
                } catch (Exception e) {
                    // Skip APIs that don't have the expected structure
                }
            }
        } catch (Exception e) {
            lastError = "Failed to list gateways: " + e.getMessage();
        }
        return gateways;
    }

    /**
     * List all AWS IP Rotator gateways across all common AWS regions (parallel execution)
     */
    /** Common AWS regions checked when listing gateways. */
    private static final String[] COMMON_REGIONS = {
        "us-east-1", "us-east-2", "us-west-1", "us-west-2",
        "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
        "ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2",
        "ca-central-1", "sa-east-1"
    };

    public List<AwsIpRotatorGateway> listGatewaysAllRegions() {
        List<AwsIpRotatorGateway> allGateways = Collections.synchronizedList(new ArrayList<>());
        listGatewaysAllRegionsStreaming((region, gateways) -> allGateways.addAll(gateways));
        return allGateways;
    }

    /**
     * List gateways across all common regions in parallel, invoking {@code onRegionResult}
     * with each region's gateways as soon as that region finishes — so callers can stream
     * results into the UI instead of waiting for every region. Returns the total count.
     *
     * The callback may be invoked concurrently from multiple region threads; callers that
     * touch Swing state must marshal onto the EDT themselves.
     */
    public int listGatewaysAllRegionsStreaming(BiConsumer<String, List<AwsIpRotatorGateway>> onRegionResult) {
        AtomicInteger total = new AtomicInteger(0);

        // Create executor service for parallel execution
        ExecutorService executor = Executors.newFixedThreadPool(Math.min(COMMON_REGIONS.length, 10));
        List<CompletableFuture<Void>> futures = new ArrayList<>();

        for (String regionName : COMMON_REGIONS) {
            CompletableFuture<Void> future = CompletableFuture.runAsync(() -> {
                List<AwsIpRotatorGateway> regionGateways = fetchGatewaysInRegion(regionName);
                if (!regionGateways.isEmpty()) {
                    total.addAndGet(regionGateways.size());
                    onRegionResult.accept(regionName, regionGateways);
                }
            }, executor);

            futures.add(future);
        }

        // Wait for all regions to complete (callbacks have already fired as each finished)
        try {
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).join();
        } catch (Exception e) {
            // Some regions may have failed, but we still return what we got
        } finally {
            executor.shutdown();
        }

        return total.get();
    }

    /**
     * Fetch all IP Rotator gateways in a single region. Returns an empty list on any
     * connection/access error so one bad region never aborts the others.
     */
    private List<AwsIpRotatorGateway> fetchGatewaysInRegion(String regionName) {
        List<AwsIpRotatorGateway> regionGateways = new ArrayList<>();
        ApiGatewayClient tempClient = null;
        try {
            Region targetRegion = Region.of(regionName);

            // Create temporary client for this region
            if (client != null) {
                tempClient = ApiGatewayClient.builder()
                        .region(targetRegion)
                        .credentialsProvider(client.serviceClientConfiguration().credentialsProvider())
                        .build();
            } else {
                return regionGateways;
            }

            // List gateways in this region
            GetRestApisRequest request = GetRestApisRequest.builder().build();
            GetRestApisResponse response = tempClient.getRestApis(request);

            for (RestApi api : response.items()) {
                try {
                    String apiId = api.id();
                    String targetUrl = getIntegrationUriForClient(tempClient, apiId);
                    if (targetUrl != null) {
                        String stageName = getStageName(tempClient, apiId);
                        String proxyUrl = String.format("https://%s.execute-api.%s.amazonaws.com/%s/",
                                apiId, targetRegion.id(), stageName);

                        regionGateways.add(new AwsIpRotatorGateway(
                                apiId,
                                api.name(),
                                api.createdDate(),
                                targetUrl,
                                proxyUrl,
                                targetRegion.id()
                        ));
                    }
                } catch (Exception e) {
                    // Skip APIs that don't have the expected structure
                }
            }
        } catch (Exception e) {
            // Skip regions where we can't connect or don't have access
        } finally {
            if (tempClient != null) {
                tempClient.close();
            }
        }
        return regionGateways;
    }

    /**
     * Delete a gateway in a specific region, retrying with exponential backoff + jitter when AWS
     * throttles the API Gateway control plane ({@link TooManyRequestsException}). Throws the real
     * exception on non-throttling errors, or once retries are exhausted — so callers can report the
     * true cause instead of a generic failure. Does NOT touch the shared {@code lastError} field,
     * making it safe to call concurrently from multiple threads.
     */
    public void deleteGatewayInRegionOrThrow(String apiId, String regionName) throws Exception {
        if (client == null) {
            throw new IllegalStateException("Client not initialized");
        }

        Region targetRegion = Region.of(regionName);
        DeleteRestApiRequest request = DeleteRestApiRequest.builder()
                .restApiId(apiId)
                .build();

        final int maxAttempts = 6;
        long backoffMs = 800L;
        TooManyRequestsException lastThrottle = null;

        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try (ApiGatewayClient tempClient = ApiGatewayClient.builder()
                    .region(targetRegion)
                    .credentialsProvider(client.serviceClientConfiguration().credentialsProvider())
                    .build()) {
                tempClient.deleteRestApi(request);
                return;
            } catch (TooManyRequestsException e) {
                lastThrottle = e;
                if (attempt < maxAttempts) {
                    long jitter = (long) (Math.random() * 250);
                    Thread.sleep(Math.min(backoffMs, 16000L) + jitter);
                    backoffMs *= 2;
                }
            }
        }

        throw new Exception("AWS throttled the delete request after " + maxAttempts
                + " attempts (TooManyRequestsException)", lastThrottle);
    }

    /**
     * Update a AWS IP Rotator gateway to point to a new URL
     */
    public boolean updateGateway(String apiId, String newTargetUrl) {
        try {
            // Remove trailing slash
            if (newTargetUrl.endsWith("/")) {
                newTargetUrl = newTargetUrl.substring(0, newTargetUrl.length() - 1);
            }

            String resourceId = getProxyResourceId(apiId);
            if (resourceId == null) {
                lastError = "Unable to find proxy resource for API";
                return false;
            }

            UpdateIntegrationRequest request = UpdateIntegrationRequest.builder()
                    .restApiId(apiId)
                    .resourceId(resourceId)
                    .httpMethod("ANY")
                    .patchOperations(
                            PatchOperation.builder()
                                    .op(Op.REPLACE)
                                    .path("/uri")
                                    .value(newTargetUrl + "/{proxy}")
                                    .build()
                    )
                    .build();

            client.updateIntegration(request);
            return true;
        } catch (Exception e) {
            lastError = "Failed to update gateway: " + e.getMessage();
            return false;
        }
    }

    /**
     * Get the resource ID for the /{proxy+} path
     */
    private String getProxyResourceId(String apiId) {
        try {
            GetResourcesRequest request = GetResourcesRequest.builder()
                    .restApiId(apiId)
                    .build();
            GetResourcesResponse response = client.getResources(request);

            for (Resource resource : response.items()) {
                if ("/{proxy+}".equals(resource.path())) {
                    return resource.id();
                }
            }
        } catch (Exception e) {
            lastError = "Failed to get resource: " + e.getMessage();
        }
        return null;
    }

    /**
     * Get the integration URI for an API (using instance client)
     */
    private String getIntegrationUri(String apiId) {
        return getIntegrationUriForClient(client, apiId);
    }

    /**
     * Get the integration URI for an API (using specified client)
     */
    private String getIntegrationUriForClient(ApiGatewayClient apiClient, String apiId) {
        try {
            String resourceId = getProxyResourceIdForClient(apiClient, apiId);
            if (resourceId == null) {
                return null;
            }

            GetIntegrationRequest request = GetIntegrationRequest.builder()
                    .restApiId(apiId)
                    .resourceId(resourceId)
                    .httpMethod("ANY")
                    .build();

            GetIntegrationResponse response = apiClient.getIntegration(request);
            String uri = response.uri();

            // Remove the /{proxy} suffix
            if (uri != null && uri.endsWith("/{proxy}")) {
                uri = uri.substring(0, uri.length() - "/{proxy}".length());
            }

            return uri;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Get the proxy resource ID for an API (using specified client)
     */
    private String getProxyResourceIdForClient(ApiGatewayClient apiClient, String apiId) {
        try {
            GetResourcesRequest request = GetResourcesRequest.builder()
                    .restApiId(apiId)
                    .build();
            GetResourcesResponse response = apiClient.getResources(request);

            for (Resource resource : response.items()) {
                if ("/{proxy+}".equals(resource.path())) {
                    return resource.id();
                }
            }
        } catch (Exception e) {
            // Silently skip
        }
        return null;
    }

    /**
     * Connects to AWS with a login.
     *
     * @throws IllegalStateException saying why it could not connect
     */
    static AwsIpRotatorManager connect(AwsLogin login) {
        AwsIpRotatorManager manager = new AwsIpRotatorManager();
        boolean connected = switch (login.method()) {
            case DEFAULT_CREDENTIALS -> manager.initializeWithDefaultCredentials(login.region());
            case PROFILE -> manager.initializeWithProfile(login.profile(), login.region());
            case ACCESS_KEY -> manager.initializeWithCredentials(login.accessKey(), login.secretKey(), login.region());
        };
        if (connected) return manager;
        manager.close();
        throw new IllegalStateException(manager.getLastError());
    }

    /**
     * Get the last error message
     */
    public String getLastError() {
        return lastError;
    }

    /**
     * Close the API Gateway client
     */
    public void close() {
        if (client != null) {
            client.close();
        }
    }

    /**
     * Data class representing a AWS IP Rotator gateway
     */
    public static class AwsIpRotatorGateway {
        public final String apiId;
        public final String name;
        public final Instant createdDate;
        public final String targetUrl;
        public final String proxyUrl;
        public final String region;

        public AwsIpRotatorGateway(String apiId, String name, Instant createdDate,
                               String targetUrl, String proxyUrl, String region) {
            this.apiId = apiId;
            this.name = name;
            this.createdDate = createdDate;
            this.targetUrl = targetUrl;
            this.proxyUrl = proxyUrl;
            this.region = region;
        }

        @Override
        public String toString() {
            return String.format("[%s] (%s) %s: %s => %s",
                    createdDate, apiId, name, proxyUrl, targetUrl);
        }
    }
}

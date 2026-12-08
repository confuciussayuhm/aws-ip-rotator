package burp;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import software.amazon.awssdk.identity.spi.AwsCredentialsIdentity;
import software.amazon.awssdk.identity.spi.IdentityProvider;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.regions.ServiceMetadata;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.*;
import software.amazon.awssdk.services.apigatewayv2.ApiGatewayV2Client;
import software.amazon.awssdk.services.apigatewayv2.model.GetApisRequest;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

/** Read-only inventory of the configured partition's API Gateway control planes. */
public final class GatewayInventory {
    /** Told the target of each rotator gateway the inventory reads from AWS, on the thread that read it. */
    interface TargetReads {
        void read(GatewayCleanup.Resource api, String targetUrl);
    }

    private static final Gson GSON = new Gson();
    private static final int PAGE_SIZE = 25;
    private static final int MAX_PAGE_SIZE = 500;
    private static final int MAX_PARALLEL_REGIONS = 8;
    private static final String PROXY_SUFFIX = "/{proxy}";
    private static final ServiceMetadata REST_SERVICE = ApiGatewayClient.serviceMetadata();
    private static final ServiceMetadata V2_SERVICE = ApiGatewayV2Client.serviceMetadata();

    private final String partition;
    private final Map<String, List<String>> supported;
    private final Function<Region, ApiGatewayClient> restClient;
    private final Function<Region, ApiGatewayV2Client> v2Client;
    private final TargetReads targetReads;

    GatewayInventory(Region configuredRegion, IdentityProvider<? extends AwsCredentialsIdentity> credentials,
                     TargetReads targetReads) {
        this(configuredRegion,
                r -> ApiGatewayClient.builder().region(r).credentialsProvider(credentials)
                        .endpointOverride(endpoint(REST_SERVICE, r)).build(),
                r -> ApiGatewayV2Client.builder().region(r).credentialsProvider(credentials)
                        .endpointOverride(endpoint(V2_SERVICE, r)).build(),
                targetReads);
    }

    // Only this package can substitute clients (offline tests). Callers supply region IDs, never endpoints.
    GatewayInventory(Region configuredRegion, Function<Region, ApiGatewayClient> restClient,
                     Function<Region, ApiGatewayV2Client> v2Client) {
        this(configuredRegion, restClient, v2Client, (api, targetUrl) -> {});
    }

    GatewayInventory(Region configuredRegion, Function<Region, ApiGatewayClient> restClient,
                     Function<Region, ApiGatewayV2Client> v2Client, TargetReads targetReads) {
        if (configuredRegion == null || !Region.regions().contains(configuredRegion) || configuredRegion.metadata() == null) {
            throw new IllegalArgumentException("Unknown configured AWS region");
        }
        this.partition = configuredRegion.metadata().partition().id();
        this.supported = Map.of("REST", regionsFor(REST_SERVICE), "V2", regionsFor(V2_SERVICE));
        this.restClient = restClient;
        this.v2Client = v2Client;
        this.targetReads = targetReads;
    }

    private List<String> regionsFor(ServiceMetadata service) {
        // The service catalog also contains aliases such as fips-us-east-1; those are not regions.
        return service.regions().stream().filter(Objects::nonNull).filter(Region.regions()::contains)
                .filter(r -> !r.isGlobalRegion() && r.metadata() != null)
                .filter(r -> partition.equals(r.metadata().partition().id()))
                .map(Region::id).distinct().sorted().toList();
    }

    private static URI endpoint(ServiceMetadata service, Region region) {
        // SDK region metadata gives an AWS hostname, not a URL. Pin it so environmental
        // service-endpoint overrides cannot redirect these credentialed inventory calls.
        return URI.create("https://" + service.endpointFor(region));
    }

    public String regions() {
        return GSON.toJson(Map.of("partition", partition, "regions", supported));
    }

    /**
     * COMPLETE refers only to this AWS page. A non-null nextPosition requires another call.
     * <p>
     * Without targetUrl, a page holds up to 25 APIs of any kind. With targetUrl, a page covers up to 500 REST APIs and
     * keeps only those named as this extension names a gateway for that target ({@link AwsIpRotatorManager#gatewayName})
     * whose backend is targetUrl without its path, the target the rotator makes gateways for. Only those named APIs have their integration read, so a page costs one call per 500
     * APIs plus two per candidate, however many other APIs the account holds. A renamed gateway is not found this way.
     */
    public String list(String region, String kind, String position, String targetUrl) {
        boolean filtered = targetUrl != null && !targetUrl.isEmpty();
        return list(region, kind, position, filtered ? () -> Target.parseBackend(targetUrl).withoutPath() : null, false);
    }

    /**
     * The check before creation: {@link #list} of REST APIs filtered to target, each match with the createdDate
     * its listing gave, so choosing among them needs no further read.
     */
    String creationPage(String region, String position, Target target) {
        return list(region, "REST", position, () -> target, true);
    }

    // filter gives the page's target, or throws IllegalArgumentException for INVALID_TARGET; null lists every API.
    // A page reports an invalid kind or region before an invalid target, so the target is read after them.
    private String list(String region, String kind, String position, Supplier<Target> filter, boolean dated) {
        boolean knownKind = kind != null && supported.containsKey(kind);
        boolean knownRegion = knownKind && region != null && supported.get(kind).contains(region);
        Page page = new Page(knownRegion ? region : null, knownKind ? kind : null);
        if (!knownKind) return page.error("INVALID_KIND");
        if (!knownRegion) return page.error("UNSUPPORTED_REGION");

        Target target = null;
        if (filter != null) {
            if (!kind.equals("REST")) return page.error("FILTER_REST_ONLY");
            try {
                target = filter.get();
            } catch (IllegalArgumentException e) {
                return page.error("INVALID_TARGET");
            }
        }

        String token = emptyToNull(position);
        try {
            Region awsRegion = Region.of(region);
            String next = kind.equals("REST") ? readRest(awsRegion, token, target, page, dated) : readV2(awsRegion, token, page);
            return page.finish(token, emptyToNull(next));
        } catch (RuntimeException e) {
            return page.error(errorCode(e));
        }
    }

    // A page filtered to a target holds up to MAX_PAGE_SIZE APIs and inspects only those named for it.
    private String readRest(Region region, String position, Target target, Page page, boolean dated) {
        int pageSize = target == null ? PAGE_SIZE : MAX_PAGE_SIZE;
        try (ApiGatewayClient client = restClient.apply(region)) {
            var response = client.getRestApis(GetRestApisRequest.builder().position(position).limit(pageSize).build());
            for (RestApi api : response.items()) {
                JsonObject item = page.row(api.id(), api.name(), "REST");
                if (target != null) {
                    if (!target.gatewayName().equalsIgnoreCase(api.name())) continue;
                    try {
                        if (!matches(client, region.id(), api.id(), target)) continue;
                        item.addProperty("targetMatch", "MATCH");
                        if (dated && api.createdDate() != null) item.addProperty("createdDate", api.createdDate().toString());
                    } catch (RuntimeException e) {
                        item.addProperty("targetMatch", "UNKNOWN");
                        item.addProperty("error", errorCode(e));
                        page.partial();
                    }
                }
                page.items.add(item);
            }
            return response.position();
        }
    }

    private String readV2(Region region, String position, Page page) {
        try (ApiGatewayV2Client client = v2Client.apply(region)) {
            var response = client.getApis(GetApisRequest.builder().nextToken(position).maxResults(String.valueOf(PAGE_SIZE)).build());
            for (var api : response.items()) {
                page.items.add(page.row(api.apiId(), api.name(), api.protocolTypeAsString()));
            }
            return response.nextToken();
        }
    }

    private boolean matches(ApiGatewayClient client, String region, String apiId, Target target) {
        String backend = readBackend(client, region, apiId);
        return backend != null && target.equals(Target.parse(backend));
    }

    /** {@link #rotatorBackend}, told to targetReads when the API has one. */
    private String readBackend(ApiGatewayClient client, String region, String apiId) {
        String backend = rotatorBackend(client, apiId);
        if (backend != null) targetReads.read(new GatewayCleanup.Resource(region, apiId), backend);
        return backend;
    }

    /**
     * The literal backend base URL of a rotator-style REST API: a /{proxy+} resource whose ANY method is an
     * HTTP_PROXY integration ending in /{proxy}. Returns null for every other API. The Burp UI lists the same APIs.
     */
    static String rotatorBackend(ApiGatewayClient client, String apiId) {
        String position = null;
        Set<String> seen = new HashSet<>();
        do {
            var resources = client.getResources(GetResourcesRequest.builder().restApiId(apiId).position(position).limit(500).build());
            if (!resources.hasItems()) throw new IllegalStateException("Missing resource list");
            for (Resource resource : resources.items()) {
                if (!"/{proxy+}".equals(resource.path())) continue;
                if (resource.hasResourceMethods() && !resource.resourceMethods().containsKey("ANY")) return null;
                var integration = client.getIntegration(GetIntegrationRequest.builder()
                        .restApiId(apiId).resourceId(resource.id()).httpMethod("ANY").build());
                if (integration.type() == null || integration.type() == IntegrationType.UNKNOWN_TO_SDK_VERSION
                        || integration.connectionType() == ConnectionType.UNKNOWN_TO_SDK_VERSION) {
                    throw new IllegalStateException("Unknown integration type");
                }
                if (integration.type() != IntegrationType.HTTP_PROXY || integration.connectionType() == ConnectionType.VPC_LINK) return null;
                String uri = integration.uri();
                if (uri == null) throw new IllegalStateException("Missing proxy integration URI");
                // Never resolve the backend. Callers compare or report only this literal endpoint.
                return uri.endsWith(PROXY_SUFFIX) ? uri.substring(0, uri.length() - PROXY_SUFFIX.length()) : null;
            }
            position = emptyToNull(resources.position());
            if (position != null && !seen.add(position)) throw new IllegalStateException("Resource pagination stalled");
        } while (position != null);
        return null;
    }

    /** REST regions of the connected partition that the rotator UI offers: the default scan for rotator gateways. */
    List<String> rotatorRegions() {
        return GatewayCreation.REGIONS.stream().filter(supported.get("REST")::contains).toList();
    }

    /**
     * Every rotator gateway in the given regions (default: {@link #rotatorRegions()}), optionally only those for
     * targetUrl: named as this extension names a gateway for that target, and with targetUrl without its path as backend,
     * the target the rotator makes gateways for. Only named
     * APIs have their backend read, so a region costs one call per 500 APIs plus a few per candidate; a renamed
     * gateway is found only without targetUrl. Regions are read completely and in parallel; regions unfinished after
     * budget report TIMEOUT.
     */
    String rotators(String[] regions, String targetUrl, Duration budget) {
        List<String> scan = regions == null || regions.length == 0 ? rotatorRegions() : Arrays.asList(regions);
        if (scan.stream().anyMatch(r -> r == null || !supported.get("REST").contains(r)) || new HashSet<>(scan).size() != scan.size()) {
            throw new IllegalArgumentException("Supply distinct REST API regions of the connected AWS partition.");
        }
        Target target = null;
        if (targetUrl != null && !targetUrl.isEmpty()) {
            target = Target.parseBackend(targetUrl).withoutPath();
        }
        Target filter = target;
        Predicate<String> named = target == null ? name -> true : target.gatewayName()::equalsIgnoreCase;
        long deadline = System.nanoTime() + budget.toNanos();
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(MAX_PARALLEL_REGIONS, scan.size()), r -> {
            Thread t = new Thread(r, "rotator-mcp-scan");
            t.setDaemon(true);
            return t;
        });
        try {
            List<Future<RegionScan>> futures = new ArrayList<>();
            for (String region : scan) futures.add(pool.submit(() -> scanRegion(region, filter, named)));
            JsonArray regionStates = new JsonArray();
            JsonArray gateways = new JsonArray();
            boolean complete = true;
            for (int i = 0; i < scan.size(); i++) {
                RegionScan result;
                try {
                    result = futures.get(i).get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                } catch (TimeoutException e) {
                    result = RegionScan.failed(scan.get(i), "TIMEOUT", null);
                } catch (ExecutionException e) {
                    result = RegionScan.failed(scan.get(i), "ERROR", "UNAVAILABLE");
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    result = RegionScan.failed(scan.get(i), "TIMEOUT", null);
                }
                complete &= "COMPLETE".equals(result.state().get("status").getAsString());
                regionStates.add(result.state());
                result.gateways().forEach(gateways::add);
            }
            JsonObject out = new JsonObject();
            out.addProperty("complete", complete);
            out.add("regions", regionStates);
            out.add("gateways", gateways);
            return out.toString();
        } finally {
            pool.shutdownNow();
        }
    }

    private record RegionScan(JsonObject state, List<JsonObject> gateways) {
        static RegionScan failed(String region, String status, String error) {
            JsonObject state = new JsonObject();
            state.addProperty("region", region);
            state.addProperty("status", status);
            if (error != null) state.addProperty("error", error);
            return new RegionScan(state, List.of());
        }
    }

    private RegionScan scanRegion(String region, Target filter, Predicate<String> named) {
        List<JsonObject> found = new ArrayList<>();
        int uninspected = 0;
        try (ApiGatewayClient client = restClient.apply(Region.of(region))) {
            String position = null;
            Set<String> seen = new HashSet<>();
            do {
                if (Thread.currentThread().isInterrupted()) return RegionScan.failed(region, "TIMEOUT", null);
                var page = client.getRestApis(GetRestApisRequest.builder().position(position).limit(500).build());
                for (RestApi api : page.items()) {
                    if (!named.test(api.name())) continue;
                    try {
                        String backend = readBackend(client, region, api.id());
                        if (backend == null || (filter != null && !sameTarget(filter, backend))) continue;
                        found.add(rotatorRow(client, region, api, backend));
                    } catch (RuntimeException e) {
                        if (Thread.currentThread().isInterrupted()) return RegionScan.failed(region, "TIMEOUT", null);
                        uninspected++;
                    }
                }
                position = emptyToNull(page.position());
                if (position != null && !seen.add(position)) throw new IllegalStateException("Pagination stalled");
            } while (position != null);
        } catch (RuntimeException e) {
            if (Thread.currentThread().isInterrupted()) return RegionScan.failed(region, "TIMEOUT", null);
            return RegionScan.failed(region, "ERROR", errorCode(e));
        }
        JsonObject state = new JsonObject();
        state.addProperty("region", region);
        state.addProperty("status", uninspected == 0 ? "COMPLETE" : "PARTIAL");
        if (uninspected > 0) state.addProperty("uninspected", uninspected);
        return new RegionScan(state, found);
    }

    private static boolean sameTarget(Target filter, String backend) {
        try {
            return filter.equals(Target.parse(backend));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Built field by field from an allowlist, never by serializing an SDK response. */
    private static JsonObject rotatorRow(ApiGatewayClient client, String region, RestApi api, String backend) {
        JsonObject row = new JsonObject();
        row.addProperty("region", region);
        row.addProperty("apiId", api.id());
        if (api.name() != null) row.addProperty("name", api.name());
        if (api.createdDate() != null) row.addProperty("createdDate", api.createdDate().toString());
        row.addProperty("targetUrl", backend);
        String proxyUrl = stageUrl(client, region, api.id());
        if (proxyUrl != null) row.addProperty("proxyUrl", proxyUrl);
        return row;
    }

    /**
     * The URL the rotator routes through for a REST API in a region of the connected partition: its deployed stage,
     * in the form a created gateway reports. Null when the API has no stage.
     */
    String proxyUrl(String region, String apiId) {
        if (region == null || !supported.get("REST").contains(region)) {
            throw new IllegalArgumentException("Supply a REST API region of the connected AWS partition.");
        }
        try (ApiGatewayClient client = restClient.apply(Region.of(region))) {
            return stageUrl(client, region, apiId);
        }
    }

    /**
     * The target of the rotator gateway at gatewayUrl, an execute-api stage URL ({@link GatewayConfig#STAGE_URL}) in a
     * REST region of the connected partition, read from AWS as the listings read it and told to targetReads. Null, with
     * nothing read, for any other URL; null too for an API that is not rotator-shaped or whose target is no HTTP(S) URL.
     * Throws when AWS cannot be read.
     */
    Target target(String gatewayUrl) {
        var stage = GatewayConfig.STAGE_URL.matcher(gatewayUrl);
        if (!stage.matches() || !supported.get("REST").contains(stage.group(2))) return null;
        String apiId = stage.group(1), region = stage.group(2);
        String backend;
        try (ApiGatewayClient client = restClient.apply(Region.of(region))) {
            backend = readBackend(client, region, apiId);
        }
        if (backend == null) return null;
        try {
            return Target.parseBackend(backend);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String stageUrl(ApiGatewayClient client, String region, String apiId) {
        var stages = client.getStages(GetStagesRequest.builder().restApiId(apiId).build());
        if (!stages.hasItem() || stages.item().isEmpty()) return null;
        // The Burp UI routes through the first stage AWS returns.
        return String.format("https://%s.execute-api.%s.amazonaws.com/%s/", apiId, region, stages.item().get(0).stageName());
    }

    private static String emptyToNull(String s) { return s == null || s.isEmpty() ? null : s; }

    private static String errorCode(RuntimeException e) {
        if (e instanceof AwsServiceException aws) {
            return switch (aws.statusCode()) {
                case 401, 403 -> "ACCESS_DENIED";
                case 404 -> "NOT_FOUND";
                case 429 -> "THROTTLED";
                default -> "AWS_ERROR";
            };
        }
        return "UNAVAILABLE";
    }

    /** Construct outbound JSON from an allowlist, never by serializing an SDK response or exception. */
    private static final class Page {
        final JsonObject json = new JsonObject();
        final JsonArray items = new JsonArray();
        final String region, kind;
        Page(String region, String kind) {
            this.region = region;
            this.kind = kind;
            json.addProperty("region", region);
            json.addProperty("kind", kind);
            json.addProperty("status", "COMPLETE");
            json.add("items", items);
            json.add("nextPosition", JsonNull.INSTANCE);
        }
        JsonObject row(String id, String name, String type) {
            JsonObject row = new JsonObject();
            row.addProperty("id", id);
            row.addProperty("name", name);
            row.addProperty("region", region);
            row.addProperty("kind", kind);
            row.addProperty("type", type);
            return row;
        }
        void partial() { json.addProperty("status", "PARTIAL"); }
        String finish(String position, String next) {
            if (next != null && next.equals(position)) {
                partial();
                json.addProperty("error", "PAGINATION_STALLED");
            } else {
                json.addProperty("nextPosition", next);
            }
            return json.toString();
        }
        String error(String code) {
            json.addProperty("status", "ERROR");
            json.addProperty("error", code);
            return json.toString();
        }
    }
}

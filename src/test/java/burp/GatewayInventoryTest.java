package burp;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.*;
import software.amazon.awssdk.services.apigatewayv2.ApiGatewayV2Client;
import software.amazon.awssdk.services.apigatewayv2.model.Api;
import software.amazon.awssdk.services.apigatewayv2.model.GetApisRequest;
import software.amazon.awssdk.services.apigatewayv2.model.GetApisResponse;

import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

class GatewayInventoryTest {
    private static final String REGION = "us-east-1";
    private static final String SECRET = "sensitive-fixture-not-for-output";
    private static final String BASE = "https://inventory.example:8443/Case%2Fpath";
    /** BASE without its path: the backend of a gateway the rotator makes for BASE. */
    private static final String HOST = "https://inventory.example:8443";
    // The name the rotator gives a gateway for BASE: aws_ip_rotator_ and the host with dots as underscores.
    private static final String NAME = "aws_ip_rotator_inventory_example";
    private final Rest rest = new Rest();
    private final V2 v2 = new V2();
    private final GatewayInventory inventory = new GatewayInventory(Region.US_EAST_1,
            region -> { assertEquals(REGION, region.id()); return rest; },
            region -> { assertEquals(REGION, region.id()); return v2; });

    @Test void catalogIsSortedAndLimitedToRealRegionsInConfiguredPartition() {
        for (Region region : List.of(Region.US_EAST_1, Region.CN_NORTH_1, Region.US_GOV_WEST_1)) {
            var reader = new GatewayInventory(region, r -> fail(), r -> fail());
            var catalog = json(reader.regions());
            assertEquals(region.metadata().partition().id(), str(catalog, "partition"));
            for (String kind : List.of("REST", "V2")) {
                var ids = catalog.getAsJsonObject("regions").getAsJsonArray(kind).asList().stream().map(e -> e.getAsString()).toList();
                assertTrue(ids.contains(region.id()));
                assertEquals(ids.stream().distinct().sorted().toList(), ids);
                for (String id : ids) {
                    assertTrue(Region.regions().contains(Region.of(id)));
                    assertFalse(Region.of(id).isGlobalRegion());
                    assertEquals(region.metadata().partition().id(), Region.of(id).metadata().partition().id());
                }
            }
        }
    }

    @Test void invalidArgumentsNeverOpenClientsOrEchoUserInput() {
        var reader = new GatewayInventory(Region.US_EAST_1, r -> fail(), r -> fail());
        for (String region : List.of("cn-north-1", "us-east-1.amazonaws.com", "fips-us-east-1", "aws-global", SECRET)) {
            assertError(reader.list(region, "REST", null, null), "UNSUPPORTED_REGION");
        }
        assertError(reader.list(null, "REST", null, null), "UNSUPPORTED_REGION");
        assertError(reader.list(REGION, null, null, null), "INVALID_KIND");
        assertError(reader.list(REGION, SECRET, null, null), "INVALID_KIND");
        assertError(reader.list(REGION, "V2", null, BASE), "FILTER_REST_ONLY");
        assertThrows(IllegalArgumentException.class, () -> new GatewayInventory(Region.of(SECRET), r -> fail(), r -> fail()));
    }

    @ParameterizedTest @ValueSource(strings = {" ", "relative/path", "file:///tmp/x", "https://user:secret@example.org/",
            "https://example.org:65536/", "https://example.org:/", "https://example.org/#part", "http://example.org?key=value"})
    void rejectInvalidTargetRatherThanSilentlyListingAll(String input) {
        assertError(inventory.list(REGION, "REST", null, input), "INVALID_TARGET");
        assertEquals(0, rest.closed);
    }

    @Test void unfilteredRestReturnsOnePageOfOrdinaryApisWithoutInspectingIntegrations() {
        rest.list = req -> {
            assertEquals("opaque+token=", req.position());
            return GetRestApisResponse.builder().items(api("a1", "A\"B\nC"), api("a2", "Other")).position("next/2").build();
        };
        var result = list("REST", "opaque+token=", "");
        assertEquals("COMPLETE", str(result, "status"));
        assertEquals("next/2", str(result, "nextPosition"));
        assertEquals(2, items(result).size());
        var row = items(result).get(0).getAsJsonObject();
        assertEquals(Set.of("id", "name", "region", "kind", "type"), row.keySet());
        assertEquals("A\"B\nC", str(row, "name"));
        assertEquals("a1", str(row, "id"));
        assertEquals("REST", str(row, "kind"));
        assertEquals("REST", str(row, "type"));
        assertEquals(REGION, str(row, "region"));
        assertFalse(result.toString().contains(SECRET));
        assertEquals(1, rest.closed);
    }

    @Test void v2ListsHttpAndWebsocketWithoutExposingEndpoints() {
        v2.list = req -> {
            assertEquals("page-2", req.nextToken());
            return GetApisResponse.builder().items(v2Api("h", "HTTP"), v2Api("w", "WEBSOCKET")).nextToken("page-3").build();
        };
        var result = list("V2", "page-2", null);
        assertEquals("COMPLETE", str(result, "status"));
        assertEquals("page-3", str(result, "nextPosition"));
        var first = items(result).get(0).getAsJsonObject();
        assertEquals("HTTP", str(first, "type"));
        assertEquals("h", str(first, "id"));
        assertEquals("name h", str(first, "name"));
        assertEquals("V2", str(first, "kind"));
        assertEquals(REGION, str(first, "region"));
        assertEquals("WEBSOCKET", str(items(result).get(1).getAsJsonObject(), "type"));
        assertFalse(result.toString().contains(SECRET));
        assertEquals(1, v2.closed);
    }

    @Test void filteredPageInspectsOnlyApisNamedForTheTargetAndKeepsUnknownRowsAndContinuation() {
        rest.list = req -> {
            assertNull(req.position());
            assertEquals(500, req.limit());
            return GetRestApisResponse.builder().items(api("a", NAME), api("b", "aws_ip_rotator_inventory"),
                    api("c", NAME.toUpperCase()), api("d", NAME), api("e", "ordinary")).position("more").build();
        };
        rest.resources = req -> {
            assertTrue(Set.of("a", "c", "d").contains(req.restApiId()), "Only APIs named for the target are inspected");
            if (req.restApiId().equals("c")) throw denied();
            if (req.position() == null) return GetResourcesResponse.builder().items(root()).position("resource-2").build();
            assertEquals("resource-2", req.position());
            return GetResourcesResponse.builder().items(proxy()).build();
        };
        rest.integration = req -> {
            assertEquals("ANY", req.httpMethod());
            assertEquals("proxy-id", req.resourceId());
            return integration(req.restApiId().equals("a") ? HOST + "/{proxy}" : "https://other.example/{proxy}");
        };
        var result = list("REST", "", "HTTPS://Inventory.Example:8443/Case%2Fpath/");
        assertEquals("PARTIAL", str(result, "status"));
        assertEquals("more", str(result, "nextPosition"));
        assertEquals(2, items(result).size());
        var match = items(result).get(0).getAsJsonObject();
        assertEquals("a", str(match, "id"));
        assertEquals("MATCH", str(match, "targetMatch"));
        var unknown = items(result).get(1).getAsJsonObject();
        assertEquals("c", str(unknown, "id"));
        assertEquals("UNKNOWN", str(unknown, "targetMatch"));
        assertEquals("ACCESS_DENIED", str(unknown, "error"));
        assertFalse(result.toString().contains(SECRET));
        assertFalse(result.toString().contains(HOST));
    }

    // The filter's path is dropped, as creation drops it: every path of the host finds the host's gateway.
    @ParameterizedTest @CsvSource({
            "http://inventory.example:8443/Case%2Fpath, false", "https://inventory.example/Case%2Fpath, false",
            "https://inventory.example:443/Case%2Fpath, false", "https://inventory.example:8443/case%2Fpath, true",
            "https://inventory.example:8443/Case/path, true", "https://inventory.example:8443/Case%2Fpath//, true",
            "https://inventory.example.evil:8443/Case%2Fpath, false", "https://INVENTORY.example:8443/Case%2Fpath/, true",
            "https://inventory.example:8443, true"})
    void targetMatchingFoldsNeitherSchemeNorPortAndDropsThePath(String filter, boolean match) {
        oneProxy();
        rest.integration = req -> integration(HOST + "/{proxy}");
        var result = list("REST", null, filter);
        assertEquals("COMPLETE", str(result, "status"));
        assertEquals(match ? 1 : 0, items(result).size());
        assertTrue(result.get("nextPosition").isJsonNull());
    }

    // A gateway made for a path before #9 is that path's, so no listing by target finds it.
    @ParameterizedTest @ValueSource(strings = {BASE, HOST})
    void aGatewayWhoseBackendHasAPathMatchesNoTarget(String filter) {
        oneProxy();
        rest.integration = req -> integration(BASE + "/{proxy}");
        var result = list("REST", null, filter);
        assertEquals("COMPLETE", str(result, "status"));
        assertEquals(0, items(result).size());
    }

    @ParameterizedTest @CsvSource({"https,443", "http,80"})
    void implicitAndExplicitDefaultPortsAreEquivalent(String scheme, int port) {
        oneProxy("aws_ip_rotator_example_org");
        String endpoint = scheme + "://example.org";
        rest.integration = req -> integration(endpoint + ":" + port + "/{proxy}");
        assertEquals(1, items(list("REST", null, endpoint + "/Base")).size());
        rest.integration = req -> integration(endpoint + "/{proxy}");
        assertEquals(1, items(list("REST", null, endpoint + ":" + port + "/Base")).size());
    }

    @Test void missingProxyOrWrongMethodTypeOrSuffixIsNotAMatch() {
        oneProxy();
        rest.resources = req -> GetResourcesResponse.builder().items(root()).build();
        assertNoMatch();
        rest.resources = req -> GetResourcesResponse.builder().items(proxy().toBuilder()
                .resourceMethods(java.util.Map.of("GET", Method.builder().build())).build()).build();
        assertNoMatch();
        rest.resources = req -> GetResourcesResponse.builder().items(proxy()).build();
        rest.integration = req -> integration(BASE);
        assertNoMatch();
        rest.integration = req -> integration(BASE + "/{proxy}").toBuilder().type(IntegrationType.HTTP).build();
        assertNoMatch();
        rest.integration = req -> integration(BASE + "/{proxy}").toBuilder().connectionType(ConnectionType.VPC_LINK).build();
        assertNoMatch();
    }

    @Test void integrationReadFailuresAndDynamicBackendsRemainUnknownNotCleanAbsences() {
        oneProxy();
        rest.integration = req -> { throw denied(); };
        assertUnknown("ACCESS_DENIED");
        rest.integration = req -> integration("https://${stageVariables.backend}/{proxy}");
        assertUnknown("UNAVAILABLE");
        rest.integration = req -> GetIntegrationResponse.builder().type(IntegrationType.HTTP_PROXY).build();
        assertUnknown("UNAVAILABLE");
    }

    @Test void stalledResourcePaginationTerminatesWithUnknownCoverage() {
        oneProxy();
        AtomicInteger reads = new AtomicInteger();
        rest.resources = req -> {
            assertTrue(reads.incrementAndGet() <= 3);
            return GetResourcesResponse.builder().items(root()).position("repeated").build();
        };
        assertUnknown("UNAVAILABLE");
        assertEquals(2, reads.get());
    }

    @Test void stalledInventoryPaginationIsNotReportedAsACompleteLastPage() {
        rest.list = req -> GetRestApisResponse.builder().items(api("a", "name")).position(req.position()).build();
        var result = list("REST", "same-token", null);
        assertEquals("PARTIAL", str(result, "status"));
        assertEquals("PAGINATION_STALLED", str(result, "error"));
        assertTrue(result.get("nextPosition").isJsonNull());
        assertEquals(1, items(result).size());
    }

    @Test void failedListingIsNotASuccessfulEmptyPageAndClosesClient() {
        rest.list = req -> { throw denied(); };
        v2.list = req -> { throw new IllegalStateException(SECRET); };
        assertError(inventory.list(REGION, "REST", null, null), "ACCESS_DENIED");
        assertError(inventory.list(REGION, "V2", null, null), "UNAVAILABLE");
        assertEquals(1, rest.closed);
        assertEquals(1, v2.closed);
    }

    private void oneProxy() { oneProxy(NAME); }
    private void oneProxy(String name) {
        rest.list = req -> GetRestApisResponse.builder().items(api("ordinary-id", name)).build();
        rest.resources = req -> GetResourcesResponse.builder().items(proxy()).build();
    }
    private void assertNoMatch() {
        var result = list("REST", null, BASE);
        assertEquals("COMPLETE", str(result, "status"));
        assertEquals(0, items(result).size());
    }
    private void assertUnknown(String error) {
        var result = list("REST", null, BASE);
        assertEquals("PARTIAL", str(result, "status"));
        assertEquals("UNKNOWN", str(items(result).get(0).getAsJsonObject(), "targetMatch"));
        assertEquals(error, str(items(result).get(0).getAsJsonObject(), "error"));
        assertFalse(result.toString().contains(SECRET));
    }
    private static void assertError(String text, String expected) {
        var result = json(text);
        assertEquals("ERROR", str(result, "status"));
        assertEquals(expected, str(result, "error"));
        assertTrue(result.get("nextPosition").isJsonNull());
        assertFalse(text.contains(SECRET));
    }
    private JsonObject list(String kind, String position, String target) { return json(inventory.list(REGION, kind, position, target)); }
    private static JsonObject json(String text) { return JsonParser.parseString(text).getAsJsonObject(); }
    private static String str(JsonObject obj, String key) { return obj.get(key).getAsString(); }
    private static JsonArray items(JsonObject obj) { return obj.getAsJsonArray("items"); }
    private static RestApi api(String id, String name) { return RestApi.builder().id(id).name(name).description(SECRET).build(); }
    private static Api v2Api(String id, String protocol) {
        return Api.builder().apiId(id).name("name " + id).protocolType(protocol).apiEndpoint("https://" + SECRET).build();
    }
    private static Resource root() { return Resource.builder().id("root").path("/").build(); }
    private static Resource proxy() { return Resource.builder().id("proxy-id").path("/{proxy+}").build(); }
    private static GetIntegrationResponse integration(String uri) {
        return GetIntegrationResponse.builder().type(IntegrationType.HTTP_PROXY).uri(uri).credentials(SECRET).build();
    }
    private static RuntimeException denied() { return ApiGatewayException.builder().statusCode(403).message(SECRET).build(); }

    // Generated SDK interfaces default unused operations to UnsupportedOperationException. Only these reads are needed.
    private static class Rest implements ApiGatewayClient {
        int closed;
        Function<GetRestApisRequest, GetRestApisResponse> list = req -> fail("Unexpected list");
        Function<GetResourcesRequest, GetResourcesResponse> resources = req -> fail("Unexpected resource read");
        Function<GetIntegrationRequest, GetIntegrationResponse> integration = req -> fail("Unexpected integration read");
        public GetRestApisResponse getRestApis(GetRestApisRequest req) { return list.apply(req); }
        public GetResourcesResponse getResources(GetResourcesRequest req) { return resources.apply(req); }
        public GetIntegrationResponse getIntegration(GetIntegrationRequest req) { return integration.apply(req); }
        public String serviceName() { return "test"; }
        public void close() { closed++; }
    }
    private static class V2 implements ApiGatewayV2Client {
        int closed;
        Function<GetApisRequest, GetApisResponse> list = req -> fail("Unexpected list");
        public GetApisResponse getApis(GetApisRequest req) { return list.apply(req); }
        public String serviceName() { return "test"; }
        public void close() { closed++; }
    }
}

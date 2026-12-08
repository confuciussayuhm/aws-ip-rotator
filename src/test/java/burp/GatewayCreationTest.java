package burp;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkClientException;
import javax.management.MBeanServerFactory;
import javax.management.ObjectName;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;

class GatewayCreationTest {
    private static final String TARGET = "https://app.example.invalid/base";
    private static final String US = "us-east-1", EU = "eu-west-1";

    private final Map<String, List<String>> pagesByRegion = new ConcurrentHashMap<>();
    private final List<String> reads = Collections.synchronizedList(new ArrayList<>());
    private final List<String> creates = Collections.synchronizedList(new ArrayList<>());
    private final AtomicReference<List<GatewayCreation.DeployedGateway>> mapped = new AtomicReference<>();
    private final Map<String, String> stageUrls = new ConcurrentHashMap<>();
    private GatewayCreation.Creator creator = (t, r, s) -> {
        creates.add(r + ":" + s);
        return new GatewayCreation.DeployedGateway(r, "id" + r.replace("-", ""), "https://x.execute-api." + r + ".amazonaws.com/" + s + "/");
    };
    private boolean mappingAllowed = true;

    static String page(String region, String status, String next, String... rows) {
        var items = new StringBuilder();
        for (String row : rows) {
            String[] p = row.split("=");
            if (items.length() > 0) items.append(',');
            items.append("{\"id\":\"").append(p[0]).append("\",\"name\":\"n\",\"region\":\"").append(region)
                    .append("\",\"kind\":\"REST\",\"type\":\"REGIONAL\",\"targetMatch\":\"").append(p[1]).append("\"}");
        }
        return "{\"region\":\"" + region + "\",\"kind\":\"REST\",\"status\":\"" + status + "\",\"items\":[" + items + "],"
                + "\"nextPosition\":" + (next == null ? "null" : "\"" + next + "\"") + "}";
    }

    private void clear(String region) { pagesByRegion.put(region, List.of(page(region, "COMPLETE", null))); }

    private GatewayCreation service() { return service(Duration.ofSeconds(GatewayCreation.MAX_WAIT_SECONDS)); }

    private GatewayCreation service(Duration maxWait) {
        return new GatewayCreation((region, position, target) -> {
            assertEquals(TARGET, target);
            reads.add(region + "@" + position);
            var pages = pagesByRegion.get(region);
            if (pages == null) throw new IllegalStateException("AccessDenied");
            return pages.get(position.isEmpty() ? 0 : Integer.parseInt(position));
        }, (region, apiId) -> new GatewayCreation.Deployment(Instant.EPOCH, stageUrls.get(region + "/" + apiId)),
                (t, r, s) -> creator.create(t, r, s), (target, gateways, active) -> {
            mapped.set(gateways);
            var m = new JsonObject();
            m.addProperty("domain", "app.example.invalid");
            m.addProperty("added", gateways.size());
            return m;
        }, () -> mappingAllowed, maxWait);
    }

    private JsonObject create(boolean map, String... regions) {
        return JsonParser.parseString(service().create(TARGET, "v1", regions, map, () -> true)).getAsJsonObject();
    }

    private static JsonObject result(JsonObject out, int i) { return out.getAsJsonArray("results").get(i).getAsJsonObject(); }

    @Test void createsWithoutPromptOnlyAfterACompleteEmptyInventory() {
        clear(US);
        var out = create(false, US);
        assertEquals(TARGET, out.get("targetUrl").getAsString());
        assertEquals("v1", out.get("stageName").getAsString());
        assertEquals("COMPLETE", out.get("state").getAsString());
        assertEquals(1, out.get("completed").getAsInt());
        assertEquals(1, out.get("total").getAsInt());
        var r = result(out, 0);
        assertEquals("CREATED", r.get("status").getAsString());
        assertEquals("iduseast1", r.get("apiId").getAsString());
        assertTrue(r.get("proxyUrl").getAsString().contains(".execute-api.us-east-1."));
        assertEquals(List.of("us-east-1:v1"), creates);
        assertFalse(out.has("mapping"));
    }

    @Test void followsEveryPageBeforeConcludingThereIsNoMatch() {
        pagesByRegion.put(US, List.of(page(US, "COMPLETE", "1"), page(US, "COMPLETE", null)));
        assertEquals("CREATED", result(create(false, US), 0).get("status").getAsString());
        assertEquals(List.of("us-east-1@", "us-east-1@1"), reads);
    }

    @Test void existingMatchIsReportedInsteadOfDuplicated() {
        pagesByRegion.put(US, List.of(page(US, "COMPLETE", "1", "abc123=MATCH"), page(US, "COMPLETE", null, "def456=MATCH")));
        var r = result(create(false, US), 0);
        assertEquals("EXISTS", r.get("status").getAsString());
        assertEquals("[\"abc123\",\"def456\"]", r.get("apiIds").toString());
        assertTrue(creates.isEmpty());
    }

    @Test void incompleteInventoryIsUnverifiedAndNothingIsCreated() {
        for (String page : List.of(page(US, "PARTIAL", null), page(US, "ERROR", null), page(US, "COMPLETE", null, "x1=UNKNOWN"),
                page(EU, "COMPLETE", null), "{\"region\":\"us-east-1\",\"kind\":\"V2\",\"status\":\"COMPLETE\",\"items\":[],\"nextPosition\":null}",
                "not json", page(US, "COMPLETE", "0"))) {
            pagesByRegion.put(US, List.of(page));
            assertEquals("UNVERIFIED", result(create(false, US), 0).get("status").getAsString(), page);
        }
        pagesByRegion.remove(US);
        assertEquals("UNVERIFIED", result(create(false, US), 0).get("status").getAsString());
        assertTrue(creates.isEmpty());
    }

    @Test void failuresCarryOnlyTheAwsErrorCode() {
        clear(US);
        creator = (t, r, s) -> { throw AwsServiceException.builder().message("secret account detail")
                .awsErrorDetails(AwsErrorDetails.builder().errorCode("TooManyRequestsException").errorMessage("secret").build()).build(); };
        var r = result(create(false, US), 0);
        assertEquals("FAILED", r.get("status").getAsString());
        assertEquals("TooManyRequestsException", r.get("error").getAsString());
        assertFalse(r.toString().contains("secret"));
        creator = (t, r2, s) -> { throw SdkClientException.create("secret network detail"); };
        assertEquals("ClientError", result(create(false, US), 0).get("error").getAsString());
        creator = (t, r2, s) -> { throw new IllegalStateException("secret"); };
        assertEquals("InternalError", result(create(false, US), 0).get("error").getAsString());
        creator = (t, r2, s) -> { throw AwsServiceException.builder().awsErrorDetails(AwsErrorDetails.builder().errorCode("Bad code: secret").build()).build(); };
        assertEquals("ServiceError", result(create(false, US), 0).get("error").getAsString());
    }

    @Test void undeployedApiIsReportedSoItCanBeCleanedUp() {
        clear(US);
        creator = (t, r, s) -> { throw new AwsIpRotatorManager.UndeployedGatewayException("half1", SdkClientException.create("x")); };
        var r = result(create(false, US), 0);
        assertEquals("FAILED", r.get("status").getAsString());
        assertEquals("half1", r.get("apiId").getAsString());
        assertEquals("ClientError", r.get("error").getAsString());
    }

    @Test void resultsKeepRequestedRegionOrderAndMixedOutcomes() {
        clear(EU);
        pagesByRegion.put(US, List.of(page(US, "COMPLETE", null, "abc123=MATCH")));
        var out = create(false, EU, US);
        assertEquals(EU, result(out, 0).get("region").getAsString());
        assertEquals("CREATED", result(out, 0).get("status").getAsString());
        assertEquals(US, result(out, 1).get("region").getAsString());
        assertEquals("EXISTS", result(out, 1).get("status").getAsString());
    }

    @Test void mappingReceivesCreatedAndExistingGatewaysInRegionOrder() {
        clear(EU);
        pagesByRegion.put(US, List.of(page(US, "COMPLETE", null, "abc123=MATCH")));
        stageUrls.put(US + "/abc123", "https://abc123.execute-api.us-east-1.amazonaws.com/prod/");
        var out = create(true, US, EU);
        assertEquals(List.of(new GatewayCreation.DeployedGateway(US, "abc123", "https://abc123.execute-api.us-east-1.amazonaws.com/prod/", true),
                new GatewayCreation.DeployedGateway(EU, "ideuwest1", "https://x.execute-api.eu-west-1.amazonaws.com/v1/")), mapped.get());
        assertEquals(2, out.getAsJsonObject("mapping").get("added").getAsInt());
        assertFalse(result(out, 0).has("proxyUrl"), "An EXISTS result keeps its shape");
    }

    @Test void mappingIsSkippedWhenNoGatewayCanBeMapped() {
        pagesByRegion.put(US, List.of(page(US, "COMPLETE", null, "abc123=MATCH")));
        assertFalse(create(true, US).has("mapping"));
        assertNull(mapped.get());
    }

    @Test void mappingRequestWithoutOptInIsRefusedBeforeAws() {
        clear(US);
        mappingAllowed = false;
        var e = assertThrows(IllegalStateException.class, () -> create(true, US));
        assertEquals(GatewayCreation.MAPPING_ACCESS_REQUIRED, e.getMessage());
        assertTrue(reads.isEmpty());
        assertTrue(creates.isEmpty());
    }

    @Test void invalidRequestsNeverReachAws() {
        clear(US);
        var s = service();
        for (String url : List.of("ftp://x.invalid", "https://u:p@x.invalid", "https://x.invalid/?q=1", "https://x.invalid/#f", "x.invalid")) {
            assertThrows(IllegalArgumentException.class, () -> s.create(url, "v1", new String[]{US}, false, () -> true), url);
        }
        for (String stage : List.of("", "bad stage", "a".repeat(129))) {
            assertThrows(IllegalArgumentException.class, () -> s.create(TARGET, stage, new String[]{US}, false, () -> true), stage);
        }
        for (String[] regions : List.of(new String[0], new String[]{"mars-1"}, new String[]{US, US})) {
            assertThrows(IllegalArgumentException.class, () -> s.create(TARGET, "v1", regions, false, () -> true));
        }
        assertThrows(IllegalArgumentException.class, () -> s.create(TARGET, "v1", null, false, () -> true));
        assertTrue(reads.isEmpty());
    }

    @Test void endedSessionCreatesNothing() {
        clear(US);
        var out = JsonParser.parseString(service().create(TARGET, "v1", new String[]{US}, false, () -> false)).getAsJsonObject();
        assertEquals("FAILED", result(out, 0).get("status").getAsString());
        assertEquals("SessionChanged", result(out, 0).get("error").getAsString());
        assertTrue(creates.isEmpty());
    }

    @Test void secondCreationIsRefusedWhileOneIsRunning() throws Exception {
        clear(US);
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var inner = creator;
        creator = (t, r, s) -> { entered.countDown(); assertTrue(release.await(10, TimeUnit.SECONDS)); return inner.create(t, r, s); };
        var s = service();
        var first = new AtomicReference<String>();
        var thread = new Thread(() -> first.set(s.create(TARGET, "v1", new String[]{US}, false, () -> true)));
        thread.start();
        assertTrue(entered.await(10, TimeUnit.SECONDS));
        var e = assertThrows(IllegalStateException.class, () -> s.create(TARGET, "v1", new String[]{US}, false, () -> true));
        assertEquals("Another gateway creation is in progress.", e.getMessage());
        release.countDown();
        thread.join(10_000);
        assertTrue(first.get().contains("CREATED"));
        assertTrue(s.create(TARGET, "v1", new String[]{US}, false, () -> true).contains("CREATED"));
    }

    @Test void slowCreationReturnsProgressAndKeepsRunning() throws Exception {
        clear(US); clear(EU);
        var release = new CountDownLatch(1);
        var inner = creator;
        creator = (t, r, s) -> {
            if (r.equals(EU)) assertTrue(release.await(10, TimeUnit.SECONDS));
            return inner.create(t, r, s);
        };
        var s = service(Duration.ofMillis(300));
        var running = JsonParser.parseString(s.create(TARGET, "v1", new String[]{US, EU}, true, () -> true)).getAsJsonObject();
        assertEquals("RUNNING", running.get("state").getAsString());
        assertEquals(1, running.get("completed").getAsInt());
        assertEquals(2, running.get("total").getAsInt());
        assertEquals("CREATED", result(running, 0).get("status").getAsString());
        assertEquals("CREATING", result(running, 1).get("status").getAsString());
        assertEquals(EU, result(running, 1).get("region").getAsString());
        assertFalse(running.has("mapping"));
        assertNull(mapped.get());
        var e = assertThrows(IllegalStateException.class, () -> s.create(TARGET, "v1", new String[]{EU}, false, () -> true));
        assertEquals(GatewayCreation.BUSY, e.getMessage());

        release.countDown();
        JsonObject done = null;
        for (int i = 0; i < 50 && (done == null || done.get("state").getAsString().equals("RUNNING")); i++) {
            done = JsonParser.parseString(s.progress(1)).getAsJsonObject();
        }
        assertEquals("COMPLETE", done.get("state").getAsString());
        assertEquals(2, done.get("completed").getAsInt());
        assertEquals("CREATED", result(done, 1).get("status").getAsString());
        assertEquals(2, done.getAsJsonObject("mapping").get("added").getAsInt());
        assertEquals(List.of("us-east-1:v1", "eu-west-1:v1"), creates);
        assertEquals(done.toString(), s.progress(0));
    }

    @Test void progressShowsRegionsStillCheckingInventory() throws Exception {
        var release = new CountDownLatch(1);
        var s = new GatewayCreation((region, position, target) -> {
            try { assertTrue(release.await(10, TimeUnit.SECONDS)); } catch (InterruptedException e) { throw new IllegalStateException(e); }
            return page(region, "COMPLETE", null);
        }, (region, apiId) -> null, (t, r, st) -> creator.create(t, r, st), (t, g, a) -> new JsonObject(), () -> true, Duration.ofMillis(200));
        var out = JsonParser.parseString(s.create(TARGET, "v1", new String[]{US}, false, () -> true)).getAsJsonObject();
        assertEquals("CHECKING", result(out, 0).get("status").getAsString());
        assertEquals(0, out.get("completed").getAsInt());
        release.countDown();
    }

    @Test void progressNeedsAJobAndABoundedWait() {
        var s = service();
        assertEquals(GatewayCreation.NO_JOB, assertThrows(IllegalStateException.class, () -> s.progress(0)).getMessage());
        assertThrows(IllegalArgumentException.class, () -> s.progress(-1));
        assertThrows(IllegalArgumentException.class, () -> s.progress(GatewayCreation.MAX_WAIT_SECONDS + 1));
    }

    @Test void regionsRunInParallel() throws Exception {
        var both = new CountDownLatch(2);
        clear(US); clear(EU);
        var inner = creator;
        var concurrent = new AtomicInteger();
        creator = (t, r, s) -> { both.countDown(); if (both.await(10, TimeUnit.SECONDS)) concurrent.incrementAndGet(); return inner.create(t, r, s); };
        create(false, US, EU);
        assertEquals(2, concurrent.get());
    }

    @Test void jmxOperationIsUnavailableUntilEnabled() throws Exception {
        clear(US);
        var bridge = new GatewayAdministration();
        var server = MBeanServerFactory.newMBeanServer();
        var name = new ObjectName(GatewayAdministration.OBJECT_NAME);
        server.registerMBean(bridge, name);
        var sig = new String[]{"java.lang.String", "java.lang.String", "[Ljava.lang.String;", "boolean"};
        var args = new Object[]{TARGET, "v1", new String[]{US}, false};
        assertThrows(Exception.class, () -> server.invoke(name, "createGateways", args, sig));
        bridge.enable(null, null, service());
        assertTrue(((String) server.invoke(name, "createGateways", args, sig)).contains("CREATED"));
        var progress = (String) server.invoke(name, "creationProgress", new Object[]{0}, new String[]{"int"});
        assertTrue(progress.contains("\"state\":\"COMPLETE\""));
        bridge.disable();
        assertThrows(IllegalStateException.class, () -> bridge.creationProgress(0));
        assertThrows(IllegalStateException.class, () -> bridge.createGateways(TARGET, "v1", new String[]{US}, false));
        assertEquals(1, creates.size());
    }
}

package burp;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.services.apigateway.model.ApiGatewayException;
import software.amazon.awssdk.services.apigateway.model.TooManyRequestsException;

import javax.management.MBeanServerFactory;
import javax.management.ObjectName;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class GatewayCleanupTest {
    private static final String SECRET = "sensitive-fixture-not-for-output";
    private final Map<String, GatewayCleanup.Shape> shapes = new ConcurrentHashMap<>();
    private final Map<String, Exception> inspectErrors = new ConcurrentHashMap<>();
    private final Map<String, Exception> deleteErrors = new ConcurrentHashMap<>();
    private final List<String> inspected = Collections.synchronizedList(new ArrayList<>());
    private final List<String> deleted = Collections.synchronizedList(new ArrayList<>());
    private final List<String> goneRows = Collections.synchronizedList(new ArrayList<>());
    private final List<String> unmapped = Collections.synchronizedList(new ArrayList<>());
    private final AtomicBoolean active = new AtomicBoolean(true);
    private volatile boolean mapped, editable, mappingFails, awsSaysGone;
    private volatile Runnable duringDelete = () -> { };

    private final GatewayCleanup.Backend backend = new GatewayCleanup.Backend() {
        public boolean supports(String region) { return GatewayCreation.REGIONS.contains(region); }
        public GatewayCleanup.Shape inspect(String region, String id) throws Exception {
            inspected.add(id);
            if (inspectErrors.containsKey(id)) throw inspectErrors.get(id);
            return shapes.getOrDefault(id, GatewayCleanup.Shape.ROTATOR);
        }
        public boolean delete(String region, String id, java.util.function.BooleanSupplier keepTrying) throws Exception {
            if (deleteErrors.containsKey(id)) throw deleteErrors.get(id);
            duringDelete.run();
            deleted.add(id);
            return !awsSaysGone;
        }
    };
    private final GatewayCleanup.Mappings mappings = new GatewayCleanup.Mappings() {
        public boolean uses(GatewayCleanup.Resource r) { return mapped; }
        public boolean editable() { return editable; }
        public JsonArray remove(GatewayCleanup.Resource r) {
            if (mappingFails) throw new IllegalStateException("save failed");
            unmapped.add(r.id());
            var entry = new JsonObject();
            entry.addProperty("domain", "target.example");
            entry.addProperty("removed", 1);
            entry.addProperty("gatewayCount", 2);
            entry.addProperty("effective", true);
            var all = new JsonArray();
            all.add(entry);
            return all;
        }
    };
    private GatewayCleanup cleanup = cleanup(Duration.ofSeconds(10));

    private GatewayCleanup cleanup(Duration maxWait) {
        return new GatewayCleanup(backend, mappings, r -> goneRows.add(r.id()), maxWait);
    }
    private JsonObject delete(String... regionIdPairs) {
        String[] regions = new String[regionIdPairs.length / 2], ids = new String[regionIdPairs.length / 2];
        for (int i = 0; i < regions.length; i++) {
            regions[i] = regionIdPairs[2 * i];
            ids[i] = regionIdPairs[2 * i + 1];
        }
        return JsonParser.parseString(cleanup.delete(regions, ids, active::get)).getAsJsonObject();
    }
    private static JsonObject result(JsonObject job, int i) { return job.getAsJsonArray("results").get(i).getAsJsonObject(); }
    private static String status(JsonObject job, int i) { return result(job, i).get("status").getAsString(); }

    @Test void deletesAnyRotatorGatewayInTheAccountAndReportsEachOne() {
        var job = delete("us-east-1", "a1", "eu-west-1", "b1", "us-east-1", "a2");
        assertEquals("COMPLETE", job.get("state").getAsString());
        assertEquals(3, job.get("completed").getAsInt());
        assertEquals(3, job.get("total").getAsInt());
        for (int i = 0; i < 3; i++) assertEquals("DELETED", status(job, i));
        assertEquals(List.of("a1", "b1", "a2"), job.getAsJsonArray("results").asList().stream()
                .map(r -> r.getAsJsonObject().get("apiId").getAsString()).toList());
        assertEquals("eu-west-1", result(job, 1).get("region").getAsString());
        assertEquals(3, deleted.size());
        assertEquals(3, goneRows.size());
        assertFalse(result(job, 0).has("mappings"));
    }

    @Test void otherApisInTheAccountAreRefused() {
        shapes.put("lambda", GatewayCleanup.Shape.OTHER);
        var job = delete("us-east-1", "lambda", "us-east-1", "rot");
        assertEquals("REFUSED", status(job, 0));
        assertEquals("NotARotatorGateway", result(job, 0).get("error").getAsString());
        assertEquals("DELETED", status(job, 1));
        assertEquals(List.of("rot"), deleted);
    }

    @Test void missingGatewayIsNotFoundAndLeavesNoStaleRowOrMapping() {
        shapes.put("old", GatewayCleanup.Shape.MISSING);
        mapped = true;
        editable = true;
        var job = delete("us-east-1", "old");
        assertEquals("NOT_FOUND", status(job, 0));
        assertTrue(deleted.isEmpty());
        assertEquals(List.of("old"), goneRows);
        assertEquals(List.of("old"), unmapped);
    }

    @Test void gatewayAlreadyGoneAtDeletionIsNotFound() {
        awsSaysGone = true;
        assertEquals("NOT_FOUND", status(delete("us-east-1", "raced"), 0));
    }

    @Test void mappedGatewayNeedsMappingAccessAndOthersStillProceed() {
        mapped = true;
        var job = delete("us-east-1", "m1");
        assertEquals("REFUSED", status(job, 0));
        assertEquals("MappingAccessDisabled", result(job, 0).get("error").getAsString());
        assertTrue(deleted.isEmpty());
        assertTrue(unmapped.isEmpty());
    }

    @Test void mappedGatewayIsRemovedFromMappingsAfterAwsDeletion() {
        mapped = true;
        editable = true;
        duringDelete = () -> assertTrue(unmapped.isEmpty());
        var job = delete("us-east-1", "m1");
        assertEquals("DELETED", status(job, 0));
        assertEquals("target.example", result(job, 0).getAsJsonArray("mappings").get(0).getAsJsonObject().get("domain").getAsString());
        assertEquals(List.of("m1"), unmapped);
    }

    @Test void mappingFailureAfterDeletionIsReportedNotHidden() {
        mapped = true;
        editable = true;
        mappingFails = true;
        var job = delete("us-east-1", "m1");
        assertEquals("DELETED", status(job, 0));
        assertEquals("MappingUpdateFailed", result(job, 0).get("mappingError").getAsString());
    }

    @Test void awsFailuresReportErrorCodesOnly() {
        inspectErrors.put("denied", ApiGatewayException.builder().statusCode(403).message(SECRET)
                .awsErrorDetails(AwsErrorDetails.builder().errorCode("AccessDeniedException").errorMessage(SECRET).build()).build());
        deleteErrors.put("busy", TooManyRequestsException.builder().statusCode(429).message(SECRET)
                .awsErrorDetails(AwsErrorDetails.builder().errorCode("TooManyRequestsException").errorMessage(SECRET).build()).build());
        deleteErrors.put("odd", new IllegalStateException(SECRET));
        var job = delete("us-east-1", "denied", "us-east-1", "busy", "us-east-1", "odd");
        assertEquals("AccessDeniedException", result(job, 0).get("error").getAsString());
        assertEquals("TooManyRequestsException", result(job, 1).get("error").getAsString());
        assertEquals("InternalError", result(job, 2).get("error").getAsString());
        for (int i = 0; i < 3; i++) assertEquals("FAILED", status(job, i));
        assertFalse(job.toString().contains(SECRET));
        assertTrue(goneRows.isEmpty());
    }

    @Test void invalidRequestsAreRejectedBeforeAws() {
        String[] many = new String[GatewayCleanup.MAX_GATEWAYS + 1], manyIds = new String[many.length];
        for (int i = 0; i < many.length; i++) { many[i] = "us-east-1"; manyIds[i] = "id" + i; }
        List<String[][]> invalid = List.of(
                new String[][]{{}, {}},
                new String[][]{{"us-east-1"}, {}},
                new String[][]{{"us-east-1"}, {"*"}},
                new String[][]{{"us-east-1"}, {"ABC"}},
                new String[][]{{"cn-north-1"}, {"abc"}},
                new String[][]{{SECRET}, {"abc"}},
                new String[][]{{null}, {"abc"}},
                new String[][]{{"us-east-1", "us-east-1"}, {"abc", "abc"}},
                new String[][]{many, manyIds});
        for (String[][] request : invalid) {
            var e = assertThrows(IllegalArgumentException.class, () -> cleanup.delete(request[0], request[1], active::get));
            assertEquals(GatewayCleanup.INVALID, e.getMessage());
        }
        assertThrows(IllegalArgumentException.class, () -> cleanup.delete(null, new String[]{"abc"}, active::get));
        assertTrue(inspected.isEmpty());
    }

    @Test void longBatchReturnsRunningSnapshotAndProgressFollowsIt() {
        cleanup = cleanup(Duration.ofMillis(200));
        var release = new CountDownLatch(1);
        duringDelete = () -> {
            try { assertTrue(release.await(10, TimeUnit.SECONDS)); } catch (InterruptedException e) { throw new IllegalStateException(e); }
        };
        var first = delete("us-east-1", "slow1", "us-east-1", "slow2");
        assertEquals("RUNNING", first.get("state").getAsString());
        assertEquals(0, first.get("completed").getAsInt());
        assertEquals("DELETING", status(first, 0));
        assertEquals("QUEUED", status(first, 1));
        var busy = assertThrows(IllegalStateException.class, () -> delete("us-east-1", "other"));
        assertEquals(GatewayCleanup.BUSY, busy.getMessage());
        assertEquals("RUNNING", JsonParser.parseString(cleanup.progress(0)).getAsJsonObject().get("state").getAsString());
        release.countDown();
        var done = JsonParser.parseString(waitForCompletion()).getAsJsonObject();
        assertEquals("COMPLETE", done.get("state").getAsString());
        assertEquals("DELETED", status(done, 1));
        assertFalse(inspected.contains("other"));
    }

    private String waitForCompletion() {
        for (int i = 0; i < 50; i++) {
            String snapshot = cleanup.progress(1);
            if (snapshot.contains("\"COMPLETE\"")) return snapshot;
        }
        return fail("Deletion did not finish");
    }

    @Test void regionsRunInParallelButOneRegionDeletesInOrder() {
        var euStarted = new CountDownLatch(1);
        var inside = new ConcurrentHashMap<Thread, AtomicInteger>();
        var maxInside = new AtomicInteger();
        var order = Collections.synchronizedList(new ArrayList<String>());
        duringDelete = () -> {
            var count = inside.computeIfAbsent(Thread.currentThread(), k -> new AtomicInteger());
            maxInside.accumulateAndGet(count.incrementAndGet(), Math::max);
            try {
                // The us-east-1 worker waits for eu-west-1: with sequential regions this would time out.
                if (!euStarted.await(5, TimeUnit.SECONDS)) order.add("timeout");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                count.decrementAndGet();
            }
        };
        var regionAwareBackend = backend;
        cleanup = new GatewayCleanup(new GatewayCleanup.Backend() {
            public boolean supports(String region) { return regionAwareBackend.supports(region); }
            public GatewayCleanup.Shape inspect(String region, String id) throws Exception { return regionAwareBackend.inspect(region, id); }
            public boolean delete(String region, String id, java.util.function.BooleanSupplier keepTrying) throws Exception {
                if (region.equals("eu-west-1")) euStarted.countDown();
                order.add(id);
                return regionAwareBackend.delete(region, id, keepTrying);
            }
        }, mappings, r -> goneRows.add(r.id()), Duration.ofSeconds(20));
        var job = delete("us-east-1", "a1", "us-east-1", "a2", "eu-west-1", "b1");
        assertEquals("COMPLETE", job.get("state").getAsString());
        assertFalse(order.contains("timeout"));
        assertTrue(order.indexOf("a1") < order.indexOf("a2"));
        assertEquals(1, maxInside.get(), "One deletion at a time per worker thread");
    }

    @Test void endedSessionStopsTheRemainingDeletions() {
        duringDelete = () -> active.set(false);
        var job = delete("us-east-1", "a1", "us-east-1", "a2");
        assertEquals("DELETED", status(job, 0));
        assertEquals("FAILED", status(job, 1));
        assertEquals("SessionChanged", result(job, 1).get("error").getAsString());
        assertEquals(List.of("a1"), deleted);
    }

    @Test void progressNeedsAJobAndABoundedWait() {
        assertEquals(GatewayCleanup.NO_JOB, assertThrows(IllegalStateException.class, () -> cleanup.progress(0)).getMessage());
        assertThrows(IllegalArgumentException.class, () -> cleanup.progress(-1));
        assertThrows(IllegalArgumentException.class, () -> cleanup.progress(26));
    }

    @Test void jmxBridgeStartsDisabledAndDeletesDirectly() throws Exception {
        var bridge = new GatewayAdministration();
        var server = MBeanServerFactory.newMBeanServer();
        var name = new ObjectName(GatewayAdministration.OBJECT_NAME);
        server.registerMBean(bridge, name);
        assertEquals(0, server.getMBeanInfo(name).getAttributes().length);
        assertEquals(10, server.getMBeanInfo(name).getOperations().length);
        String[] regions = {"us-east-1"}, ids = {"abc"};
        assertThrows(IllegalStateException.class, () -> bridge.deleteGateways(regions, ids));
        bridge.enable(null, cleanup, null);
        var result = (String) server.invoke(name, "deleteGateways", new Object[]{regions, ids},
                new String[]{String[].class.getName(), String[].class.getName()});
        assertEquals("DELETED", status(JsonParser.parseString(result).getAsJsonObject(), 0));
        var progress = (String) server.invoke(name, "deletionProgress", new Object[]{0}, new String[]{"int"});
        assertTrue(progress.contains("COMPLETE"));
        bridge.disable();
        assertThrows(IllegalStateException.class, () -> bridge.deleteGateways(regions, ids));
        assertThrows(IllegalStateException.class, () -> bridge.deletionProgress(0));
        assertEquals(List.of("abc"), deleted);
    }
}

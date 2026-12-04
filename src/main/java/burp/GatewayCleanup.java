package burp;

import com.google.gson.JsonObject;
import com.google.gson.JsonArray;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Deletes rotator gateways in the connected AWS account without operator interaction, as a background job.
 * Any rotator-style REST API can be deleted, whichever Burp project or machine created it; other APIs are refused.
 */
final class GatewayCleanup {
    static final int MAX_GATEWAYS = 500;
    static final String INVALID =
            "Supply 1 to " + MAX_GATEWAYS + " distinct gateways, each a REST API region of the connected AWS partition and an API ID.";
    static final String BUSY = "Another gateway deletion is in progress.";
    static final String NO_JOB = "No gateway deletion has started since MCP administration was enabled.";
    private static final int MAX_PARALLEL_REGIONS = 8;

    record Resource(String region, String id) {}
    enum Shape { ROTATOR, OTHER, MISSING }
    interface Backend {
        boolean supports(String region);
        Shape inspect(String region, String id) throws Exception;
        /** Returns false when AWS reports the API no longer exists. */
        boolean delete(String region, String id, BooleanSupplier keepTrying) throws Exception;
    }
    interface Mappings {
        boolean uses(Resource resource);
        boolean editable();
        /** Removes the gateway from every mapping and returns one entry per changed mapping. */
        JsonArray remove(Resource resource);
    }

    private final Backend aws;
    private final Mappings mappings;
    private final Consumer<Resource> gone;
    private final Duration maxWait;
    private ProgressJob current;

    GatewayCleanup(Backend aws, Mappings mappings, Consumer<Resource> gone) {
        this(aws, mappings, gone, Duration.ofSeconds(ProgressJob.MAX_WAIT_SECONDS));
    }

    GatewayCleanup(Backend aws, Mappings mappings, Consumer<Resource> gone, Duration maxWait) {
        this.aws = aws;
        this.mappings = mappings;
        this.gone = gone;
        this.maxWait = maxWait;
    }

    /** Starts one deletion job and waits at most maxWait for it; the job keeps running afterwards. */
    String delete(String[] regions, String[] ids, BooleanSupplier active) {
        List<Resource> items = validate(regions, ids);
        List<JsonObject> heads = new ArrayList<>();
        for (Resource r : items) {
            JsonObject head = new JsonObject();
            head.addProperty("region", r.region());
            head.addProperty("apiId", r.id());
            heads.add(head);
        }
        ProgressJob job;
        synchronized (this) {
            if (current != null && !current.isDone()) throw new IllegalStateException(BUSY);
            job = new ProgressJob(new JsonObject(), heads);
            current = job;
        }
        job.start("rotator-mcp-delete", () -> run(job, items, active));
        return job.await(maxWait);
    }

    /** Reports the latest deletion job of this session, waiting up to waitSeconds for it to finish. */
    String progress(int waitSeconds) {
        Duration wait = ProgressJob.waitFor(waitSeconds, maxWait);
        ProgressJob job;
        synchronized (this) {
            job = current;
        }
        if (job == null) throw new IllegalStateException(NO_JOB);
        return job.await(wait);
    }

    private List<Resource> validate(String[] regions, String[] ids) {
        if (regions == null || ids == null || regions.length != ids.length || regions.length == 0 || regions.length > MAX_GATEWAYS) {
            throw new IllegalArgumentException(INVALID);
        }
        List<Resource> items = new ArrayList<>();
        Set<Resource> seen = new HashSet<>();
        for (int i = 0; i < regions.length; i++) {
            Resource r = new Resource(regions[i], ids[i]);
            if (r.region() == null || r.id() == null || !r.id().matches("[a-z0-9]{1,32}") || !aws.supports(r.region()) || !seen.add(r)) {
                throw new IllegalArgumentException(INVALID);
            }
            items.add(r);
        }
        return items;
    }

    // AWS throttles REST API deletion per account and region: one worker per region, deleting in order.
    private void run(ProgressJob job, List<Resource> items, BooleanSupplier active) {
        Map<String, List<Integer>> byRegion = new LinkedHashMap<>();
        for (int i = 0; i < items.size(); i++) byRegion.computeIfAbsent(items.get(i).region(), k -> new ArrayList<>()).add(i);
        List<Runnable> tasks = new ArrayList<>();
        for (List<Integer> indices : byRegion.values()) {
            tasks.add(() -> {
                for (int i : indices) {
                    JsonObject outcome;
                    try {
                        outcome = deleteOne(job, i, items.get(i), active);
                    } catch (RuntimeException e) {
                        outcome = job.failed(i, active.getAsBoolean() ? "InternalError" : "SessionChanged");
                    }
                    job.finish(i, outcome);
                }
            });
        }
        ProgressJob.runAll(tasks, MAX_PARALLEL_REGIONS, "rotator-mcp-delete-region");
    }

    private JsonObject deleteOne(ProgressJob job, int i, Resource r, BooleanSupplier active) {
        if (!active.getAsBoolean()) return job.failed(i, "SessionChanged");
        job.phase(i, "CHECKING");
        Shape shape;
        try {
            shape = aws.inspect(r.region(), r.id());
        } catch (Exception e) {
            return job.failed(i, code(e, active));
        }
        if (shape == Shape.OTHER) return refused(job, i, "NotARotatorGateway");
        boolean mapped = mappings.uses(r);
        if (shape == Shape.MISSING) return finishGone(job, i, r, "NOT_FOUND", mapped && mappings.editable());
        if (mapped && !mappings.editable()) return refused(job, i, "MappingAccessDisabled");
        if (!active.getAsBoolean()) return job.failed(i, "SessionChanged");
        job.phase(i, "DELETING");
        boolean deleted;
        try {
            deleted = aws.delete(r.region(), r.id(), active);
        } catch (Exception e) {
            return job.failed(i, code(e, active));
        }
        return finishGone(job, i, r, deleted ? "DELETED" : "NOT_FOUND", mapped);
    }

    // A mapping must not keep routing to an API that no longer exists.
    private JsonObject finishGone(ProgressJob job, int i, Resource r, String status, boolean unmap) {
        gone.accept(r);
        JsonObject o = job.outcome(i);
        o.addProperty("status", status);
        if (unmap) {
            try {
                o.add("mappings", mappings.remove(r));
            } catch (RuntimeException e) {
                o.addProperty("mappingError", "MappingUpdateFailed");
            }
        }
        return o;
    }

    private static JsonObject refused(ProgressJob job, int i, String reason) {
        JsonObject o = job.outcome(i);
        o.addProperty("status", "REFUSED");
        o.addProperty("error", reason);
        return o;
    }

    private static String code(Exception e, BooleanSupplier active) {
        return active.getAsBoolean() ? GatewayCreation.errorCode(e) : "SessionChanged";
    }
}

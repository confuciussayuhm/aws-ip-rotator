package burp;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.exception.SdkClientException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Creates rotator gateways for one target URL in several regions without operator interaction.
 * A region is only provisioned after a complete read of its API list shows no gateway of this extension for the target.
 * One job runs at a time per administration session; callers read its progress while it runs.
 */
final class GatewayCreation {
    static final List<String> REGIONS = List.of("us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1", "ap-south-1", "ap-northeast-1",
            "ap-northeast-2", "ap-southeast-1", "ap-southeast-2", "ca-central-1", "sa-east-1");
    static final String MAPPING_ACCESS_REQUIRED = "Enable mapping access in the rotator Domain Mappings tab.";
    static final String BUSY = "Another gateway creation is in progress.";
    static final String NO_JOB = "No gateway creation has started since MCP administration was enabled.";
    static final int MAX_WAIT_SECONDS = ProgressJob.MAX_WAIT_SECONDS;
    // AWS creation quotas are per region, so every region can run at once.
    private static final int MAX_PARALLEL = REGIONS.size();

    record Draft(String targetUrl, String stageName, List<String> regions) {
        Draft {
            if (targetUrl == null || targetUrl.length() > 2048 || !targetUrl.chars().allMatch(c -> c >= 33 && c <= 126)
                    || !GatewayInventory.validTarget(targetUrl)) {
                throw new IllegalArgumentException("Supply one literal HTTP(S) base URL without credentials, query or fragment.");
            }
            if (stageName == null || !stageName.matches("[a-zA-Z0-9_-]{1,128}") || AwsIpRotatorExtension.isStagNameBanned(stageName)) {
                throw new IllegalArgumentException("Supply a stage name accepted by the Create Gateway dialog.");
            }
            if (regions == null || regions.isEmpty() || regions.size() > REGIONS.size()
                    || regions.stream().anyMatch(r -> r == null || !REGIONS.contains(r))
                    || new HashSet<>(regions).size() != regions.size()) {
                throw new IllegalArgumentException("Select distinct regions supported by the Create Gateway dialog.");
            }
            regions = List.copyOf(regions);
        }
    }

    record Created(String region, String apiId, String proxyUrl) {}
    interface Pages { String read(String region, String position, String target); }
    interface Creator { Created create(String targetUrl, String region, String stageName) throws Exception; }
    interface Mapper { JsonObject add(String targetUrl, List<Created> gateways, BooleanSupplier active); }

    enum Check { NO_MATCH, MATCH, UNKNOWN }
    record Lookup(Check check, List<String> apiIds) {}

    private final Pages pages;
    private final Creator creator;
    private final Mapper mapper;
    private final BooleanSupplier mappingAllowed;
    private final Duration maxWait;
    private ProgressJob current;

    GatewayCreation(Pages pages, Creator creator, Mapper mapper, BooleanSupplier mappingAllowed) {
        this(pages, creator, mapper, mappingAllowed, Duration.ofSeconds(MAX_WAIT_SECONDS));
    }

    GatewayCreation(Pages pages, Creator creator, Mapper mapper, BooleanSupplier mappingAllowed, Duration maxWait) {
        this.pages = pages;
        this.creator = creator;
        this.mapper = mapper;
        this.mappingAllowed = mappingAllowed;
        this.maxWait = maxWait;
    }

    /** Starts one creation job and waits at most {@link #MAX_WAIT_SECONDS} for it; the job keeps running afterwards. */
    String create(String targetUrl, String stageName, String[] regions, boolean addToMapping, BooleanSupplier active) {
        var draft = new Draft(targetUrl, stageName, regions == null ? null : Arrays.asList(regions));
        if (addToMapping && !mappingAllowed.getAsBoolean()) throw new IllegalStateException(MAPPING_ACCESS_REQUIRED);
        JsonObject header = new JsonObject();
        header.addProperty("targetUrl", draft.targetUrl());
        header.addProperty("stageName", draft.stageName());
        List<JsonObject> heads = new ArrayList<>();
        for (String region : draft.regions()) {
            JsonObject head = new JsonObject();
            head.addProperty("region", region);
            heads.add(head);
        }
        ProgressJob job;
        synchronized (this) {
            if (current != null && !current.isDone()) throw new IllegalStateException(BUSY);
            job = new ProgressJob(header, heads);
            current = job;
        }
        job.start("rotator-mcp-create", () -> run(job, draft, addToMapping, active));
        return job.await(maxWait);
    }

    /** Reports the latest job of this session, waiting up to waitSeconds for it to finish. */
    String progress(int waitSeconds) {
        Duration wait = ProgressJob.waitFor(waitSeconds, maxWait);
        ProgressJob job;
        synchronized (this) {
            job = current;
        }
        if (job == null) throw new IllegalStateException(NO_JOB);
        return job.await(wait);
    }

    private void run(ProgressJob job, Draft draft, boolean addToMapping, BooleanSupplier active) {
        Created[] created = new Created[job.size()];
        List<Runnable> tasks = new ArrayList<>();
        for (int i = 0; i < job.size(); i++) {
            int index = i;
            tasks.add(() -> {
                Outcome o;
                try {
                    o = createIn(draft, job.outcome(index), active, phase -> job.phase(index, phase));
                } catch (RuntimeException e) {
                    o = failed(job.outcome(index), "InternalError");
                }
                created[index] = o.created();
                job.finish(index, o.json());
            });
        }
        ProgressJob.runAll(tasks, MAX_PARALLEL, "rotator-mcp-create-region");
        List<Created> made = new ArrayList<>();
        for (Created c : created) {
            if (c != null) made.add(c);
        }
        if (addToMapping && !made.isEmpty()) job.trailer("mapping", addToMapping(draft.targetUrl(), made, active));
    }

    private record Outcome(JsonObject json, Created created) {}

    private Outcome createIn(Draft draft, JsonObject r, BooleanSupplier active, Consumer<String> phase) {
        String region = r.get("region").getAsString();
        if (!active.getAsBoolean()) return failed(r, "SessionChanged");
        phase.accept("CHECKING");
        Lookup lookup = check(draft.targetUrl(), region, pages, active);
        if (lookup.check() == Check.MATCH) {
            r.addProperty("status", "EXISTS");
            JsonArray ids = new JsonArray();
            lookup.apiIds().forEach(ids::add);
            r.add("apiIds", ids);
            return new Outcome(r, null);
        }
        if (lookup.check() == Check.UNKNOWN) {
            r.addProperty("status", "UNVERIFIED");
            return new Outcome(r, null);
        }
        if (!active.getAsBoolean()) return failed(r, "SessionChanged");
        phase.accept("CREATING");
        try {
            Created c = creator.create(draft.targetUrl(), region, draft.stageName());
            r.addProperty("status", "CREATED");
            r.addProperty("apiId", c.apiId());
            r.addProperty("proxyUrl", c.proxyUrl());
            return new Outcome(r, c);
        } catch (AwsIpRotatorManager.UndeployedGatewayException e) {
            r.addProperty("apiId", e.apiId);
            return failed(r, errorCode(e.getCause()));
        } catch (Exception e) {
            return failed(r, errorCode(e));
        }
    }

    private JsonObject addToMapping(String targetUrl, List<Created> created, BooleanSupplier active) {
        JsonObject failure = new JsonObject();
        if (!mappingAllowed.getAsBoolean()) {
            failure.addProperty("error", "MappingAccessDisabled");
            return failure;
        }
        try {
            return mapper.add(targetUrl, List.copyOf(created), active);
        } catch (RuntimeException e) {
            failure.addProperty("error", active.getAsBoolean() ? "InternalError" : "SessionChanged");
            return failure;
        }
    }

    private static Outcome failed(JsonObject r, String error) {
        r.addProperty("status", "FAILED");
        r.addProperty("error", error);
        return new Outcome(r, null);
    }

    static String errorCode(Throwable e) {
        if (e instanceof AwsServiceException ase) {
            String code = ase.awsErrorDetails() == null ? null : ase.awsErrorDetails().errorCode();
            return code != null && code.matches("[A-Za-z]{1,64}") ? code : "ServiceError";
        }
        if (e instanceof SdkClientException) return "ClientError";
        return "InternalError";
    }

    // Only a complete, exhausted REST inventory is evidence that the target has no rotator-style match.
    static Lookup check(String targetUrl, String region, Pages pages, BooleanSupplier active) {
        String token = "";
        Set<String> seen = new HashSet<>();
        List<String> ids = new ArrayList<>();
        boolean unknown = true;
        try {
            for (int i = 0; i < 100 && active.getAsBoolean(); i++) {
                var page = JsonParser.parseString(pages.read(region, token, targetUrl)).getAsJsonObject();
                if (!region.equals(page.get("region").getAsString()) || !"REST".equals(page.get("kind").getAsString())
                        || "ERROR".equals(page.get("status").getAsString())) {
                    break;
                }
                boolean incomplete = !"COMPLETE".equals(page.get("status").getAsString());
                for (var row : page.getAsJsonArray("items")) {
                    var item = row.getAsJsonObject();
                    if ("MATCH".equals(item.get("targetMatch").getAsString())) ids.add(item.get("id").getAsString());
                    else incomplete = true;
                }
                var next = page.get("nextPosition");
                if (next == null || next.isJsonNull()) {
                    unknown = incomplete || !active.getAsBoolean();
                    break;
                }
                token = next.getAsString();
                if (incomplete || token.isEmpty() || !seen.add(token)) break;
            }
        } catch (RuntimeException ignored) {
            unknown = true;
        }
        if (!ids.isEmpty()) return new Lookup(Check.MATCH, List.copyOf(ids));
        return new Lookup(unknown ? Check.UNKNOWN : Check.NO_MATCH, List.of());
    }
}

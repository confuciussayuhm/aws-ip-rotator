package burp;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.apigateway.model.RestApi;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Produces the sample testGateways, createGateways and creationProgress replies that burp-mcp-server checks against its
 * side of the contract. Each sample in src/test/resources/contract/testGateways/, src/test/resources/contract/createGateways/
 * and src/test/resources/contract/creationProgress/ holds the MBean call and this rotator's reply to it. burp-mcp-server
 * keeps identical copies in the same three folders of its own repo, src/test/resources/contract/testGateways/,
 * src/test/resources/contract/createGateways/ and src/test/resources/contract/creationProgress/, and its tests prove it
 * accepts them, so a change to any of these replies shows up on both sides. After a deliberate change, run with
 * -DupdateContract=true to rewrite the samples, then copy each folder to the same folder in burp-mcp-server and delete
 * any sample it no longer needs. burp-mcp-server's RotatorContractSamplesTest fails {@code ./gradlew test} there until
 * the two sets match.
 */
class GatewayContractTest {
    private static final Path CONTRACT = Path.of("src/test/resources/contract");
    private static final Gson PRETTY = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private static final String HOME = "https://abc123.execute-api.us-east-1.amazonaws.com/v1/";
    private static final String RELAY = "https://def456.execute-api.eu-west-1.amazonaws.com/v1";
    private static final String BLOCKED = "https://ghi789.execute-api.ap-southeast-2.amazonaws.com/prod/";
    private static final String SILENT = "https://jkl012.execute-api.sa-east-1.amazonaws.com/v1/";
    private static final String BROKEN = "https://mno345.execute-api.eu-central-1.amazonaws.com/v1/";

    /** Replies by gateway URL; a missing gateway gets no reply, and BROKEN fails to send. */
    private static final Map<String, GatewayProbe.Reply> REPLIES = Map.of(
            HOME, new GatewayProbe.Reply(200, null, "text/html; charset=utf-8", 5120,
                    "<!doctype html>\n<title>Home & \"more\"</title>\t<p class='x'>a=b</p>"),
            RELAY, new GatewayProbe.Reply(403, "MissingAuthenticationTokenException", "application/json", 42,
                    "{\"message\":\"Missing Authentication Token\"}", true),
            BLOCKED, new GatewayProbe.Reply(403, "ForbiddenException:http://internal.amazon.com/coral/com.amazon.coral.service/",
                    "application/json", 23, "{\"message\":\"Forbidden\"}"));

    private static final GatewayProbe.Sender SENDER = (url, method, headers, timeout) -> {
        if (url.startsWith(BROKEN)) throw new IOException("connection reset");
        for (var e : REPLIES.entrySet()) if (url.startsWith(e.getKey())) return e.getValue();
        return null;
    };

    @Test void echoesHeaderNamesAndEachGatewayResultForChosenUrls() throws IOException {
        var bridge = new GatewayAdministration();
        bridge.setProbe(new GatewayProbe(SENDER));
        bridge.enable(null, null, null);
        check("gatewayUrls-with-headers.json", bridge, "", new String[]{HOME, RELAY, BLOCKED, SILENT, BROKEN}, "GET",
                "/account?tab=1", new String[]{"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                        "Cookie: session=secret-value; theme=dark", "X-Trace:  1 "}, 5);
    }

    @Test void echoesHeaderNamesAndEachGatewayResultForADomain() throws IOException {
        var domains = new MappingStore();
        domains.addGateway("target.example", new GatewayConfig(BLOCKED, "ap-southeast-2"));
        domains.addGateway("target.example", new GatewayConfig(HOME, ""));
        var bridge = new GatewayAdministration();
        bridge.setProbe(new GatewayProbe(SENDER));
        bridge.setMappingAccess(new MappingAccess(domains, () -> false, new MappingTableModel(domains, (d, enabled) -> {})));
        check("domain-with-headers.json", bridge, "target.example", new String[0], "HEAD", "/api/health?probe=1",
                new String[]{"Authorization: Bearer secret-value"}, 10);
    }

    // createGateways for target.example: what each region of the fake account holds, and what creating there does.
    private static final String TARGET = "https://target.example";
    private static final String NEW_HERE = "us-east-1", HELD_HERE = "eu-west-1", REFUSED_HERE = "ap-southeast-2",
            UNDEPLOYED_HERE = "eu-central-1", UNLISTED_HERE = "sa-east-1";

    @Test void reportsEachRegionAndTheMappingForATargetWithoutAPath() throws IOException {
        var account = holdingAGateway();
        account.failListings(UNLISTED_HERE);
        checkCreation("targetUrl-without-path.json", creating(account, new MappingStore()), TARGET, "v1",
                new String[]{NEW_HERE, HELD_HERE, REFUSED_HERE, UNDEPLOYED_HERE, UNLISTED_HERE}, true);
    }

    @Test void notesTheDroppedPathOfATargetWithAPath() throws IOException {
        checkCreation("targetUrl-with-path.json", creating(new RotatorAccount(), new MappingStore()), TARGET + "/app/login",
                "v2", new String[]{NEW_HERE}, false);
    }

    // creationProgress for target.example while its job runs: one region still reads its API list, one still creates.
    private static final String LISTING_HERE = "ap-northeast-1", CREATING_HERE = "eu-west-2";

    @Test void reportsEachRegionOfACreationStillRunning() throws Exception {
        var account = holdingAGateway();
        var listing = account.holdListings(LISTING_HERE);
        var creating = account.holdCreations(CREATING_HERE);
        try {
            // No wait for the job, so each call answers at once while regions are held, whatever waitSeconds it gives.
            var bridge = creating(account, new MappingStore(), Duration.ZERO);
            bridge.createGateways(TARGET, "v1", new String[]{NEW_HERE, HELD_HERE, LISTING_HERE, CREATING_HERE}, false);
            assertTrue(listing.awaitReached(), LISTING_HERE + " reads its API list");
            assertTrue(creating.awaitReached(), CREATING_HERE + " creates its gateway");
            awaitCompleted(bridge, 2);
            checkProgress("running.json", bridge, 10);
        } finally {
            listing.release();
            creating.release();
        }
    }

    /** An account whose HELD_HERE region holds a deployed gateway for target.example. */
    private static RotatorAccount holdingAGateway() {
        var account = new RotatorAccount();
        account.add(HELD_HERE, RestApi.builder().id("k7m2p9q4r1").name("aws_ip_rotator_target_example")
                .createdDate(Instant.parse("2026-11-02T09:15:00Z")).build(), TARGET + "/{proxy}", "prod");
        return account;
    }

    private static GatewayAdministration creating(RotatorAccount account, MappingStore domains) {
        return creating(account, domains, Duration.ofSeconds(GatewayCreation.MAX_WAIT_SECONDS));
    }

    /**
     * MCP administration whose creation checks each region in account and adds to domains' mappings with the master switch
     * on, waiting at most maxWait for its job. Creating a gateway is stubbed: once account lets the region's creations go
     * on, it is refused in REFUSED_HERE, leaves an undeployed REST API in UNDEPLOYED_HERE and succeeds elsewhere.
     */
    private static GatewayAdministration creating(RotatorAccount account, MappingStore domains, Duration maxWait) {
        GatewayInventory inventory = account.inventory();
        var creation = new GatewayCreation(inventory::creationPage, inventory::proxyUrl,
                account.creator((target, region, stage) -> switch (region) {
                    case REFUSED_HERE -> throw awsError("LimitExceededException");
                    case UNDEPLOYED_HERE ->
                            throw new AwsIpRotatorManager.UndeployedGatewayException("w3x8z1c6v5", awsError("TooManyRequestsException"));
                    default -> new GatewayCreation.DeployedGateway(region, "n4b7q2t9e6",
                            "https://n4b7q2t9e6.execute-api." + region + ".amazonaws.com/" + stage + "/");
                }), (target, gateways, active) -> MappingAddition.add(domains, target, gateways, true, reason -> {}).toJson(),
                () -> true, error -> {}, maxWait);
        var bridge = new GatewayAdministration();
        bridge.enable(null, null, creation);
        return bridge;
    }

    /** Reads creationProgress until that many regions have finished; a held region does not finish. */
    private static void awaitCompleted(GatewayAdministration bridge, int completed) throws InterruptedException {
        for (int i = 0; i < 200; i++) {
            if (JsonParser.parseString(bridge.creationProgress(0)).getAsJsonObject().get("completed").getAsInt() == completed) return;
            Thread.sleep(50);
        }
        fail("Fewer than " + completed + " regions finished within ten seconds");
    }

    private static AwsServiceException awsError(String code) {
        return AwsServiceException.builder().message("Rate exceeded")
                .awsErrorDetails(AwsErrorDetails.builder().errorCode(code).errorMessage("Rate exceeded").build()).build();
    }

    /** elapsedSeconds is measured, so the sample replaces it with a fixed value. */
    private static void checkCreation(String file, GatewayAdministration bridge, String targetUrl, String stageName,
                                      String[] regions, boolean addToDomainMapping) throws IOException {
        var request = new JsonObject();
        request.addProperty("targetUrl", targetUrl);
        request.addProperty("stageName", stageName);
        request.add("regions", strings(regions));
        request.addProperty("addToDomainMapping", addToDomainMapping);
        JsonObject reply = JsonParser.parseString(bridge.createGateways(targetUrl, stageName, regions, addToDomainMapping))
                .getAsJsonObject();
        assertEquals("COMPLETE", reply.get("state").getAsString(), "every region finishes within the call's wait");
        steadyElapsedSeconds(reply, 4);
        compare("createGateways", file, request, reply);
    }

    /**
     * Each held region stays at its step until the snapshot is taken, so only elapsedSeconds is measured, and the sample
     * replaces it with a fixed value.
     */
    private static void checkProgress(String file, GatewayAdministration bridge, int waitSeconds) throws IOException {
        var request = new JsonObject();
        request.addProperty("waitSeconds", waitSeconds);
        JsonObject reply = JsonParser.parseString(bridge.creationProgress(waitSeconds)).getAsJsonObject();
        assertEquals("RUNNING", reply.get("state").getAsString());
        List<String> statuses = new ArrayList<>();
        reply.getAsJsonArray("results").forEach(r -> statuses.add(r.getAsJsonObject().get("status").getAsString()));
        assertEquals(List.of("CREATED", "EXISTS", "CHECKING", "CREATING"), statuses);
        assertEquals(2, reply.get("completed").getAsInt());
        assertEquals(4, reply.get("total").getAsInt());
        steadyElapsedSeconds(reply, 12);
        compare("creationProgress", file, request, reply);
    }

    /** Replaces the measured elapsedSeconds with fixed, after checking it is a plain whole number. */
    private static void steadyElapsedSeconds(JsonObject reply, long fixed) {
        var elapsed = reply.getAsJsonPrimitive("elapsedSeconds");
        assertTrue(elapsed.isNumber() && elapsed.getAsString().matches("0|[1-9][0-9]*"), "elapsedSeconds");
        reply.addProperty("elapsedSeconds", fixed);
    }

    private static void check(String file, GatewayAdministration bridge, String domain, String[] gatewayUrls, String method,
                              String path, String[] headers, int timeoutSeconds) throws IOException {
        var request = new JsonObject();
        request.addProperty("domain", domain);
        request.add("gatewayUrls", strings(gatewayUrls));
        request.addProperty("method", method);
        request.addProperty("path", path);
        request.add("headers", strings(headers));
        request.addProperty("timeoutSeconds", timeoutSeconds);
        JsonElement reply = steadyTimings(bridge.testGateways(domain, gatewayUrls, method, path, headers, timeoutSeconds));
        assertFalse(reply.toString().contains("secret-value"), "header values are never echoed");
        compare("testGateways", file, request, reply);
    }

    /** Writes the sample with -DupdateContract=true; fails unless the stored sample holds this call and reply. */
    private static void compare(String operation, String file, JsonObject request, JsonElement reply) throws IOException {
        var sample = new JsonObject();
        sample.add("request", request);
        sample.add("reply", reply);
        String expected = PRETTY.toJson(sample) + "\n";

        Path samples = CONTRACT.resolve(operation);
        Path sampleFile = samples.resolve(file);
        if (Boolean.getBoolean("updateContract")) {
            Files.createDirectories(samples);
            Files.writeString(sampleFile, expected, StandardCharsets.UTF_8);
        }
        assertTrue(Files.exists(sampleFile), "Missing " + sampleFile + "; run with -DupdateContract=true to write it.");
        // A Windows checkout can turn the sample's line endings into CRLF.
        assertEquals(expected, Files.readString(sampleFile, StandardCharsets.UTF_8).replace("\r\n", "\n"),
                "The " + operation + " reply changed. If that is deliberate, run with -DupdateContract=true and copy " + samples
                        + " to burp-mcp-server, whose RotatorContractSamplesTest checks that its copies match.");
    }

    /** elapsedMs is measured, so the sample replaces it with a fixed value after checking it is a plain whole number. */
    private static JsonElement steadyTimings(String reply) {
        JsonObject parsed = JsonParser.parseString(reply).getAsJsonObject();
        JsonArray results = parsed.getAsJsonArray("results");
        for (int i = 0; i < results.size(); i++) {
            JsonObject result = results.get(i).getAsJsonObject();
            var elapsed = result.getAsJsonPrimitive("elapsedMs");
            assertTrue(elapsed.isNumber() && elapsed.getAsString().matches("0|[1-9][0-9]*"), "results[" + i + "].elapsedMs");
            result.addProperty("elapsedMs", 100L * (i + 1));
        }
        return parsed;
    }

    private static JsonArray strings(String[] values) {
        var array = new JsonArray();
        for (String v : values) array.add(v);
        return array;
    }
}

package burp;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Produces the sample testGateways replies that burp-mcp-server checks against its side of the contract. Each sample
 * in src/test/resources/contract/testGateways/ holds the MBean call and this rotator's reply to it. burp-mcp-server
 * keeps identical copies, and its tests prove it accepts them, so a change to the reply shows up on both sides.
 * After a deliberate change, run with -DupdateContract=true to rewrite the samples, then copy them to the same folder in
 * burp-mcp-server and delete any it no longer needs. burp-mcp-server's RotatorContractSamplesTest fails
 * {@code ./gradlew test} there until the two sets match.
 */
class GatewayContractTest {
    private static final Path SAMPLES = Path.of("src/test/resources/contract/testGateways");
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
        var domain = new DomainConfig("target.example");
        domain.addGateway(new GatewayConfig(BLOCKED, "ap-southeast-2"));
        domain.addGateway(new GatewayConfig(HOME, ""));
        Map<String, DomainConfig> domains = new LinkedHashMap<>(Map.of(domain.getDomain(), domain));
        var bridge = new GatewayAdministration();
        bridge.setProbe(new GatewayProbe(SENDER));
        bridge.setMappingAccess(new MappingAccess(domains, () -> false, new MappingTableModel(domains, (d, enabled) -> {})));
        check("domain-with-headers.json", bridge, "target.example", new String[0], "HEAD", "/api/health?probe=1",
                new String[]{"Authorization: Bearer secret-value"}, 10);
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
        var sample = new JsonObject();
        sample.add("request", request);
        sample.add("reply", reply);
        String expected = PRETTY.toJson(sample) + "\n";

        Path sampleFile = SAMPLES.resolve(file);
        if (Boolean.getBoolean("updateContract")) {
            Files.createDirectories(SAMPLES);
            Files.writeString(sampleFile, expected, StandardCharsets.UTF_8);
        }
        assertTrue(Files.exists(sampleFile), "Missing " + sampleFile + "; run with -DupdateContract=true to write it.");
        // A Windows checkout can turn the sample's line endings into CRLF.
        assertEquals(expected, Files.readString(sampleFile, StandardCharsets.UTF_8).replace("\r\n", "\n"),
                "The testGateways reply changed. If that is deliberate, run with -DupdateContract=true and copy "
                        + SAMPLES + " to burp-mcp-server, whose RotatorContractSamplesTest checks that its copies match.");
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

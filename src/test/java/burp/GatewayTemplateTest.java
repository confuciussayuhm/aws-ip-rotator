package burp;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The API definition the rotator imports to create a gateway: every method on the root path and below it reaches the
 * target, so a HEAD or POST for / gets the target's answer and not API Gateway's own 403.
 */
class GatewayTemplateTest {
    private static final Target TARGET = Target.parseBackend("https://target.example");

    private static JsonObject paths() {
        return JsonParser.parseString(AwsIpRotatorManager.getSwaggerTemplate(TARGET)).getAsJsonObject()
                .getAsJsonObject("paths");
    }

    @Test void theRootPassesEveryMethodToTheTargetsRoot() {
        JsonObject root = paths().getAsJsonObject("/");

        assertEquals(java.util.Set.of("x-amazon-apigateway-any-method"), root.keySet());
        JsonObject integration = root.getAsJsonObject("x-amazon-apigateway-any-method")
                .getAsJsonObject("x-amazon-apigateway-integration");
        assertEquals("http_proxy", integration.get("type").getAsString());
        assertEquals("ANY", integration.get("httpMethod").getAsString());
        assertEquals("https://target.example/", integration.get("uri").getAsString());
    }

    @Test void theRootForwardsTheXForwardedForHeaderAndNamesNoPathParameterItHasNot() {
        JsonObject method = paths().getAsJsonObject("/").getAsJsonObject("x-amazon-apigateway-any-method");

        assertEquals(JsonParser.parseString("""
                [{"name": "X-My-X-Forwarded-For", "in": "header", "required": false, "type": "string"}]
                """), method.get("parameters"));
        assertEquals(JsonParser.parseString("""
                {"integration.request.header.X-Forwarded-For": "method.request.header.X-My-X-Forwarded-For"}
                """), method.getAsJsonObject("x-amazon-apigateway-integration").get("requestParameters"));
        assertFalse(method.getAsJsonObject("x-amazon-apigateway-integration").has("cacheKeyParameters"));
    }

    @Test void everyPathBelowTheRootIsProxiedAsBefore() {
        assertEquals(JsonParser.parseString("""
                {
                  "x-amazon-apigateway-any-method": {
                    "produces": ["application/json"],
                    "parameters": [
                      {"name": "proxy", "in": "path", "required": true, "type": "string"},
                      {"name": "X-My-X-Forwarded-For", "in": "header", "required": false, "type": "string"}
                    ],
                    "responses": {},
                    "x-amazon-apigateway-integration": {
                      "uri": "https://target.example/{proxy}",
                      "responses": {"default": {"statusCode": "200"}},
                      "requestParameters": {
                        "integration.request.path.proxy": "method.request.path.proxy",
                        "integration.request.header.X-Forwarded-For": "method.request.header.X-My-X-Forwarded-For"
                      },
                      "passthroughBehavior": "when_no_match",
                      "httpMethod": "ANY",
                      "cacheNamespace": "irx7tm",
                      "cacheKeyParameters": ["method.request.path.proxy"],
                      "type": "http_proxy"
                    }
                  }
                }
                """), paths().get("/{proxy+}"));
        assertEquals(java.util.Set.of("/", "/{proxy+}"), paths().keySet());
    }
}

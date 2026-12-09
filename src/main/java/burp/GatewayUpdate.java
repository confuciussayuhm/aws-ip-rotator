package burp;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.ConnectionType;
import software.amazon.awssdk.services.apigateway.model.GetResourcesRequest;
import software.amazon.awssdk.services.apigateway.model.GetStagesRequest;
import software.amazon.awssdk.services.apigateway.model.IntegrationType;
import software.amazon.awssdk.services.apigateway.model.NotFoundException;
import software.amazon.awssdk.services.apigateway.model.Op;
import software.amazon.awssdk.services.apigateway.model.PatchOperation;
import software.amazon.awssdk.services.apigateway.model.Resource;
import software.amazon.awssdk.services.apigateway.model.Stage;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * Update Gateway: points a rotator REST API at a new target, in the region the API lives in. A root resource without
 * an ANY method, as the rotator made one before it gave the root ANY, gets one first: an HTTP proxy to the new target's
 * root, so every method on / reaches the target and not only the ones the root had. The HTTP proxy integrations of the
 * root and /{proxy+} resources change next, then one new deployment goes to every stage, because a stage serves the
 * methods and integrations of its deployment and not the ones the API holds now. When a step fails, the update puts back
 * what it changed: each stage it moved returns to its previous deployment, each integration to its previous URI and an
 * ANY method it added is removed, so the target the AWS Gateways table reads from the integrations stays the one the
 * stages serve. A deployment made before the failure stays in the API, unused.
 */
final class GatewayUpdate {
    private final Function<Region, ApiGatewayClient> restClient;

    /** restClient makes an API Gateway client for a region; the update closes each one it uses. */
    GatewayUpdate(Function<Region, ApiGatewayClient> restClient) {
        this.restClient = restClient;
    }

    /**
     * Whether every stage now serves the new target; the target the gateway had before, null when it could not be read
     * or AWS held a URL the target parser refuses; whether the update added ANY on / and kept it; and a sentence for the
     * user that says so and names the step that failed, if one did.
     */
    record Result(boolean updated, Target previousTarget, boolean addedRootAny, String message) {}

    /**
     * The ANY method on / of a gateway the rotator creates for a target, read from the template it imports, so that the
     * method Update Gateway adds to an older root is the one a created root has: the method request parameters it
     * declares, each with whether it is required, and its integration's type, HTTP method, URI, passthrough behaviour
     * and request parameter mappings, such as the one handing the target the X-Forwarded-For header a caller sets.
     */
    private record CreatedRoot(Map<String, Boolean> parameters, IntegrationType type, String httpMethod, String uri,
                               String passthroughBehavior, Map<String, String> mappings) {
        static CreatedRoot of(Target target) {
            JsonObject method = JsonParser.parseString(AwsIpRotatorManager.getSwaggerTemplate(target)).getAsJsonObject()
                    .getAsJsonObject("paths").getAsJsonObject("/").getAsJsonObject("x-amazon-apigateway-any-method");
            Map<String, Boolean> parameters = new LinkedHashMap<>();
            for (JsonElement element : method.getAsJsonArray("parameters")) {
                JsonObject parameter = element.getAsJsonObject();
                // Swagger's "in" names where the parameter is as API Gateway does, but for the query string.
                String in = parameter.get("in").getAsString();
                parameters.put("method.request." + ("query".equals(in) ? "querystring" : in) + "."
                        + parameter.get("name").getAsString(), parameter.get("required").getAsBoolean());
            }
            JsonObject integration = method.getAsJsonObject("x-amazon-apigateway-integration");
            Map<String, String> mappings = new LinkedHashMap<>();
            for (var mapping : integration.getAsJsonObject("requestParameters").entrySet()) {
                mappings.put(mapping.getKey(), mapping.getValue().getAsString());
            }
            // The template writes the type and the passthrough behaviour in lower case, the API takes them in upper case.
            return new CreatedRoot(parameters, IntegrationType.fromValue(upperCase(integration, "type")),
                    integration.get("httpMethod").getAsString(), integration.get("uri").getAsString(),
                    upperCase(integration, "passthroughBehavior"), mappings);
        }

        private static String upperCase(JsonObject integration, String field) {
            return integration.get(field).getAsString().toUpperCase(Locale.ROOT);
        }
    }

    /** The HTTP method that stands for every method: the one /{proxy+} has, and the one the update gives the root. */
    private static final String ANY = "ANY";

    /** One HTTP proxy integration to repoint: its resource and method, the URI it has, and the one it gets. */
    private record ProxyIntegration(String resourceId, String path, String method, String previousUri, String newUri) {
        String step() { return "updating the " + path + " " + method + " integration"; }
    }

    /** Points api at target, which names no path, then deploys every stage of api. */
    Result update(GatewayCleanup.Resource api, Target target) {
        if (target.hasPath()) throw new IllegalArgumentException("A gateway serves a whole host, not " + target.url());
        try (ApiGatewayClient client = restClient.apply(Region.of(api.region()))) {
            return new Run(client, api).update(target);
        }
    }

    /**
     * One update of one REST API through one client. It keeps what it has changed so far, the integrations it repointed
     * and the stages it deployed, so that a failed step can put them back.
     */
    private static final class Run {
        private final ApiGatewayClient client;
        private final String id;
        private final String where;
        private final List<ProxyIntegration> changed = new ArrayList<>();
        private final List<Stage> deployed = new ArrayList<>();
        /** The root resource's id, and whether it lacks an ANY method; read with the integrations. */
        private String rootId;
        private boolean rootLacksAny;
        /** Whether the update has tried to add ANY on the root, so a failed step removes it. */
        private boolean addingRootAny;
        /** The target as AWS holds it, for the messages; null until read. */
        private String previous;
        /** previous as the target parser reads it; null when the parser refuses it. */
        private Target previousTarget;

        Run(ApiGatewayClient client, GatewayCleanup.Resource api) {
            this.client = client;
            this.id = api.id();
            this.where = "REST API " + api.id() + " in " + api.region();
        }

        Result update(Target target) {
            List<Stage> stages;
            List<ProxyIntegration> integrations;
            try {
                previous = GatewayInventory.rotatorBackend(client, id);
                if (previous == null) {
                    return new Result(false, null, false, where + " has no rotator proxy integration on /{proxy+} to repoint. "
                            + "Nothing was changed.");
                }
                previousTarget = parsed(previous);
                stages = client.getStages(GetStagesRequest.builder().restApiId(id).build()).item();
                if (stages.isEmpty()) {
                    return new Result(false, previousTarget, false, where + " has no stage to deploy, so no URL would serve "
                            + target.url() + ". Nothing was changed.");
                }
                integrations = integrations(target);
            } catch (RuntimeException e) {
                return new Result(false, null, false, "Update Gateway could not read " + where + ": " + e.getMessage()
                        + ". Nothing was changed.");
            }

            if (rootLacksAny) {
                addingRootAny = true;
                try {
                    addRootAny(target);
                } catch (RuntimeException e) {
                    return failed("adding ANY on /", e);
                }
            }
            for (ProxyIntegration integration : integrations) {
                changed.add(integration);
                try {
                    repoint(integration, integration.newUri());
                } catch (RuntimeException e) {
                    return failed(integration.step(), e);
                }
            }
            // One deployment, which every stage then takes: AWS lets an account create about one deployment every five
            // seconds, so a deployment per stage would be throttled from the second stage on.
            String deployment;
            try {
                deployment = client.createDeployment(b -> b.restApiId(id).description("AWS IP Rotator")).id();
            } catch (RuntimeException e) {
                return failed("creating a deployment", e);
            }
            for (Stage stage : stages) {
                deployed.add(stage);
                try {
                    moveStage(stage.stageName(), deployment);
                } catch (RuntimeException e) {
                    return failed("deploying stage " + stage.stageName(), e);
                }
            }
            return new Result(true, previousTarget, addingRootAny, "Updated " + where + " from " + previous + " to "
                    + target.url() + ", and deployed " + (stages.size() == 1 ? "stage " : "stages ")
                    + String.join(", ", stages.stream().map(Stage::stageName).toList()) + "."
                    + (addingRootAny ? " Added ANY on /, so every method on the root path now reaches the target." : ""));
        }

        // AWS can hold a URL the rotator never makes, such as one with a query; it names no host the mappings know.
        private static Target parsed(String backend) {
            try {
                return Target.parseBackend(backend);
            } catch (IllegalArgumentException e) {
                return null;
            }
        }

        /** The HTTP proxy integrations of the root's methods, and the /{proxy+} ANY one the AWS Gateways table reads. */
        private List<ProxyIntegration> integrations(Target target) {
            List<ProxyIntegration> integrations = new ArrayList<>();
            String position = null;
            Set<String> seen = new HashSet<>();
            do {
                var page = client.getResources(GetResourcesRequest.builder().restApiId(id).position(position).limit(500).build());
                for (Resource resource : page.items()) {
                    if ("/".equals(resource.path())) {
                        rootId = resource.id();
                        rootLacksAny = !resource.resourceMethods().containsKey(ANY);
                        for (String method : resource.resourceMethods().keySet()) {
                            String uri = proxyUri(resource.id(), method);
                            if (uri == null) continue;
                            integrations.add(new ProxyIntegration(resource.id(), "/", method, uri, target.url() + "/"));
                        }
                    } else if ("/{proxy+}".equals(resource.path())) {
                        String uri = proxyUri(resource.id(), ANY);
                        integrations.add(new ProxyIntegration(resource.id(), "/{proxy+}", ANY, uri, target.url() + "/{proxy}"));
                    }
                }
                position = page.position() == null || page.position().isEmpty() ? null : page.position();
                if (position != null && !seen.add(position)) throw new IllegalStateException("Resource pagination stalled");
            } while (position != null);
            return integrations;
        }

        /** The URI of a method's integration when it is an HTTP proxy to the internet, else null. */
        private String proxyUri(String resourceId, String method) {
            var integration = client.getIntegration(b -> b.restApiId(id).resourceId(resourceId).httpMethod(method));
            boolean proxy = integration.type() == IntegrationType.HTTP_PROXY && integration.connectionType() != ConnectionType.VPC_LINK;
            return proxy ? integration.uri() : null;
        }

        /** Gives the root the ANY method a gateway created for target has on its root: an HTTP proxy to target's root. */
        private void addRootAny(Target target) {
            CreatedRoot created = CreatedRoot.of(target);
            client.putMethod(b -> b.restApiId(id).resourceId(rootId).httpMethod(ANY).authorizationType("NONE")
                    .apiKeyRequired(false).requestParameters(created.parameters()));
            client.putIntegration(b -> b.restApiId(id).resourceId(rootId).httpMethod(ANY).type(created.type())
                    .integrationHttpMethod(created.httpMethod()).uri(created.uri()).connectionType(ConnectionType.INTERNET)
                    .passthroughBehavior(created.passthroughBehavior()).requestParameters(created.mappings()));
        }

        private void repoint(ProxyIntegration integration, String uri) {
            client.updateIntegration(b -> b.restApiId(id).resourceId(integration.resourceId()).httpMethod(integration.method())
                    .patchOperations(PatchOperation.builder().op(Op.REPLACE).path("/uri").value(uri).build()));
        }

        /** Has the stage serve the given deployment. */
        private void moveStage(String stageName, String deployment) {
            client.updateStage(b -> b.restApiId(id).stageName(stageName).patchOperations(
                    PatchOperation.builder().op(Op.REPLACE).path("/deploymentId").value(deployment).build()));
        }

        /**
         * After step failed: returns each deployed stage to its previous deployment and each changed integration to its
         * previous URI, the one that failed included in case AWS applied it, removes the ANY on / it added, if AWS holds
         * one, and says what happened.
         */
        private Result failed(String step, RuntimeException cause) {
            String restoreStep = null;
            String restoreError = null;
            for (int i = deployed.size() - 1; i >= 0; i--) {
                Stage stage = deployed.get(i);
                if (stage.deploymentId() == null) continue;
                try {
                    moveStage(stage.stageName(), stage.deploymentId());
                } catch (RuntimeException e) {
                    if (restoreStep == null) {
                        restoreStep = "returning stage " + stage.stageName() + " to its previous deployment";
                        restoreError = e.getMessage();
                    }
                }
            }
            for (int i = changed.size() - 1; i >= 0; i--) {
                ProxyIntegration integration = changed.get(i);
                try {
                    repoint(integration, integration.previousUri());
                } catch (RuntimeException e) {
                    if (restoreStep == null) {
                        restoreStep = "putting back the " + integration.path() + " " + integration.method() + " integration";
                        restoreError = e.getMessage();
                    }
                }
            }
            if (addingRootAny) {
                try {
                    client.deleteMethod(b -> b.restApiId(id).resourceId(rootId).httpMethod(ANY));
                } catch (NotFoundException e) {
                    // AWS never added it
                } catch (RuntimeException e) {
                    if (restoreStep == null) {
                        restoreStep = "removing the ANY method it added on /";
                        restoreError = e.getMessage();
                    }
                }
            }
            String message = "Update Gateway failed while " + step + " of " + where + ": " + cause.getMessage() + ". ";
            message += restoreStep == null
                    ? "It was put back to " + previous + ", which its stages serve as before."
                    : "Putting it back to " + previous + " failed too, while " + restoreStep + ": " + restoreError
                            + ". Its stages may not serve the target the AWS Gateways table lists for it; run Update Gateway again.";
            return new Result(false, previousTarget, false, message);
        }
    }
}

package burp;

import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.ConnectionType;
import software.amazon.awssdk.services.apigateway.model.GetResourcesRequest;
import software.amazon.awssdk.services.apigateway.model.GetStagesRequest;
import software.amazon.awssdk.services.apigateway.model.IntegrationType;
import software.amazon.awssdk.services.apigateway.model.Op;
import software.amazon.awssdk.services.apigateway.model.PatchOperation;
import software.amazon.awssdk.services.apigateway.model.Resource;
import software.amazon.awssdk.services.apigateway.model.Stage;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

/**
 * Update Gateway: points a rotator REST API at a new target, in the region the API lives in. The HTTP proxy
 * integrations of the root and /{proxy+} resources change first, then one new deployment goes to every stage, because a
 * stage serves the integrations of its deployment and not the ones the API holds now. When a step fails, the update puts
 * back what it changed: each stage it moved returns to its previous deployment and each integration to its previous URI,
 * so the target the AWS Gateways table reads from the integrations stays the one the stages serve. A deployment made
 * before the failure stays in the API, unused.
 */
final class GatewayUpdate {
    private final Function<Region, ApiGatewayClient> restClient;

    /** restClient makes an API Gateway client for a region; the update closes each one it uses. */
    GatewayUpdate(Function<Region, ApiGatewayClient> restClient) {
        this.restClient = restClient;
    }

    /**
     * Whether every stage now serves the new target; the target the gateway had before, null when it could not be read;
     * and a sentence for the user that names the step that failed, if one did.
     */
    record Result(boolean updated, String previousTarget, String message) {}

    /** One HTTP proxy integration to repoint: its resource and method, the URI it has, and the one it gets. */
    private record Wiring(String resourceId, String path, String method, String previousUri, String newUri) {
        String step() { return "updating the " + path + " " + method + " integration"; }
    }

    /** Points api at target, which names no path, then deploys every stage of api. */
    Result update(GatewayCleanup.Resource api, Target target) {
        if (target.hasPath()) throw new IllegalArgumentException("A gateway serves a whole host, not " + target.url());
        String where = "REST API " + api.id() + " in " + api.region();
        try (ApiGatewayClient client = restClient.apply(Region.of(api.region()))) {
            String id = api.id();
            String previous;
            List<Stage> stages;
            List<Wiring> wirings;
            try {
                previous = GatewayInventory.rotatorBackend(client, id);
                if (previous == null) {
                    return new Result(false, null, where + " has no rotator proxy integration on /{proxy+} to repoint. "
                            + "Nothing was changed.");
                }
                stages = client.getStages(GetStagesRequest.builder().restApiId(id).build()).item();
                if (stages.isEmpty()) {
                    return new Result(false, previous, where + " has no stage to deploy, so no URL would serve "
                            + target.url() + ". Nothing was changed.");
                }
                wirings = wirings(client, id, target);
            } catch (RuntimeException e) {
                return new Result(false, null, "Update Gateway could not read " + where + ": " + e.getMessage()
                        + ". Nothing was changed.");
            }

            List<Wiring> changed = new ArrayList<>();
            for (Wiring wiring : wirings) {
                changed.add(wiring);
                try {
                    repoint(client, id, wiring, wiring.newUri());
                } catch (RuntimeException e) {
                    return failed(client, id, where, wiring.step(), e, previous, changed, List.of());
                }
            }
            // One deployment, which every stage then takes: AWS lets an account create about one deployment every five
            // seconds, so a deployment per stage would be throttled from the second stage on.
            String deployment;
            try {
                deployment = client.createDeployment(b -> b.restApiId(id).description("AWS IP Rotator")).id();
            } catch (RuntimeException e) {
                return failed(client, id, where, "creating a deployment", e, previous, changed, List.of());
            }
            List<Stage> deployed = new ArrayList<>();
            for (Stage stage : stages) {
                deployed.add(stage);
                try {
                    moveStage(client, id, stage.stageName(), deployment);
                } catch (RuntimeException e) {
                    return failed(client, id, where, "deploying stage " + stage.stageName(), e, previous, changed, deployed);
                }
            }
            return new Result(true, previous, "Updated " + where + " from " + previous + " to " + target.url()
                    + ", and deployed " + (stages.size() == 1 ? "stage " : "stages ")
                    + String.join(", ", stages.stream().map(Stage::stageName).toList()) + ".");
        }
    }

    /** The HTTP proxy integrations of the root's methods, and the /{proxy+} ANY one the AWS Gateways table reads. */
    private static List<Wiring> wirings(ApiGatewayClient client, String id, Target target) {
        List<Wiring> wirings = new ArrayList<>();
        String position = null;
        Set<String> seen = new HashSet<>();
        do {
            var page = client.getResources(GetResourcesRequest.builder().restApiId(id).position(position).limit(500).build());
            for (Resource resource : page.items()) {
                if ("/".equals(resource.path())) {
                    for (String method : resource.resourceMethods().keySet()) {
                        String uri = proxyUri(client, id, resource.id(), method);
                        if (uri != null) wirings.add(new Wiring(resource.id(), "/", method, uri, target.url() + "/"));
                    }
                } else if ("/{proxy+}".equals(resource.path())) {
                    String uri = proxyUri(client, id, resource.id(), "ANY");
                    wirings.add(new Wiring(resource.id(), "/{proxy+}", "ANY", uri, target.url() + "/{proxy}"));
                }
            }
            position = page.position() == null || page.position().isEmpty() ? null : page.position();
            if (position != null && !seen.add(position)) throw new IllegalStateException("Resource pagination stalled");
        } while (position != null);
        return wirings;
    }

    /** The URI of a method's integration when it is an HTTP proxy to the internet, else null. */
    private static String proxyUri(ApiGatewayClient client, String id, String resourceId, String method) {
        var integration = client.getIntegration(b -> b.restApiId(id).resourceId(resourceId).httpMethod(method));
        boolean proxy = integration.type() == IntegrationType.HTTP_PROXY && integration.connectionType() != ConnectionType.VPC_LINK;
        return proxy ? integration.uri() : null;
    }

    private static void repoint(ApiGatewayClient client, String id, Wiring wiring, String uri) {
        client.updateIntegration(b -> b.restApiId(id).resourceId(wiring.resourceId()).httpMethod(wiring.method())
                .patchOperations(PatchOperation.builder().op(Op.REPLACE).path("/uri").value(uri).build()));
    }

    /** Has the stage serve the given deployment. */
    private static void moveStage(ApiGatewayClient client, String id, String stageName, String deployment) {
        client.updateStage(b -> b.restApiId(id).stageName(stageName).patchOperations(
                PatchOperation.builder().op(Op.REPLACE).path("/deploymentId").value(deployment).build()));
    }

    /**
     * After step failed: returns each deployed stage to its previous deployment and each changed integration to its
     * previous URI, the one that failed included in case AWS applied it, and says what happened.
     */
    private static Result failed(ApiGatewayClient client, String id, String where, String step, RuntimeException cause,
                                 String previous, List<Wiring> changed, List<Stage> deployed) {
        String restoreStep = null;
        String restoreError = null;
        for (int i = deployed.size() - 1; i >= 0; i--) {
            Stage stage = deployed.get(i);
            if (stage.deploymentId() == null) continue;
            try {
                moveStage(client, id, stage.stageName(), stage.deploymentId());
            } catch (RuntimeException e) {
                if (restoreStep == null) {
                    restoreStep = "returning stage " + stage.stageName() + " to its previous deployment";
                    restoreError = e.getMessage();
                }
            }
        }
        for (int i = changed.size() - 1; i >= 0; i--) {
            Wiring wiring = changed.get(i);
            try {
                repoint(client, id, wiring, wiring.previousUri());
            } catch (RuntimeException e) {
                if (restoreStep == null) {
                    restoreStep = "putting back the " + wiring.path() + " " + wiring.method() + " integration";
                    restoreError = e.getMessage();
                }
            }
        }
        String message = "Update Gateway failed while " + step + " of " + where + ": " + cause.getMessage() + ". ";
        message += restoreStep == null
                ? "It was put back to " + previous + ", which its stages serve as before."
                : "Putting it back to " + previous + " failed too, while " + restoreStep + ": " + restoreError
                        + ". Its stages may not serve the target the AWS Gateways table lists for it; run Update Gateway again.";
        return new Result(false, previous, message);
    }
}

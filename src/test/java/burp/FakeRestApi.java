package burp;

import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.*;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One rotator REST API as API Gateway keeps it, behind the client calls an update makes. An integration change reaches
 * no traffic until a deployment snapshots it: a request through a stage reaches what that stage's deployment holds,
 * while a listing reads the integrations themselves. Records each change call, and fails any whose label starts with a
 * prefix given to {@link #failOn}.
 */
final class FakeRestApi implements ApiGatewayClient {
    static final String ROOT = "root-id";
    static final String PROXY = "proxy-id";
    private static final Map<String, String> PATHS = Map.of(ROOT, "/", PROXY, "/{proxy+}");

    /** The integration a method holds: its type and the URI it sends requests to. */
    private record MethodIntegration(IntegrationType type, String uri) {}

    final String id;
    private final Map<String, Map<String, MethodIntegration>> methods = new LinkedHashMap<>();
    private final Map<String, String> stages = new LinkedHashMap<>();
    private final Map<String, Map<String, Map<String, MethodIntegration>>> deployments = new HashMap<>();
    private final List<String> failing = new ArrayList<>();
    /** Each change call made, as "updateIntegration / GET uri", "createDeployment", "createDeployment stage" or "updateStage stage id". */
    final List<String> changes = new ArrayList<>();
    int closed;

    /** A REST API made the way the rotator makes one for target, deployed once to each stage. */
    FakeRestApi(String id, String target, String... stageNames) {
        this.id = id;
        methods.put(ROOT, new LinkedHashMap<>(Map.of("GET", new MethodIntegration(IntegrationType.HTTP_PROXY, target + "/"))));
        methods.put(PROXY, new LinkedHashMap<>(Map.of("ANY", new MethodIntegration(IntegrationType.HTTP_PROXY, target + "/{proxy}"))));
        deployments.put("dep-0", snapshot());
        for (String stage : stageNames) stages.put(stage, "dep-0");
    }

    FakeRestApi method(String resource, String method, IntegrationType type, String uri) {
        methods.get(resource).put(method, new MethodIntegration(type, uri));
        deployments.put("dep-0", snapshot());
        return this;
    }

    FakeRestApi failOn(String changePrefix) {
        failing.add(changePrefix);
        return this;
    }

    /** The target a request for path reaches through stage: what the stage's deployment holds, not the integrations. */
    String served(String stage, String path) {
        var deployed = deployments.get(stages.get(stage));
        if (path.equals("/")) return deployed.get(ROOT).get("GET").uri();
        return deployed.get(PROXY).get("ANY").uri().replace("{proxy}", path.substring(1));
    }

    /** The uri an integration holds now, deployed or not. */
    String integration(String resource, String method) {
        return methods.get(resource).get(method).uri();
    }

    private Map<String, Map<String, MethodIntegration>> snapshot() {
        Map<String, Map<String, MethodIntegration>> copy = new LinkedHashMap<>();
        methods.forEach((resource, byMethod) -> copy.put(resource, new LinkedHashMap<>(byMethod)));
        return copy;
    }

    private void change(String label) {
        changes.add(label);
        for (String prefix : failing) {
            if (label.startsWith(prefix)) {
                throw BadRequestException.builder().statusCode(400).message("Simulated failure of " + label).build();
            }
        }
    }

    private void known(String restApiId) {
        if (!id.equals(restApiId)) throw NotFoundException.builder().statusCode(404).message("Invalid API identifier specified").build();
    }

    @Override public GetResourcesResponse getResources(GetResourcesRequest request) {
        known(request.restApiId());
        List<Resource> items = new ArrayList<>();
        methods.forEach((resource, byMethod) -> {
            Map<String, Method> summaries = new LinkedHashMap<>();
            byMethod.keySet().forEach(m -> summaries.put(m, Method.builder().build()));
            items.add(Resource.builder().id(resource).path(PATHS.get(resource)).resourceMethods(summaries).build());
        });
        return GetResourcesResponse.builder().items(items).build();
    }

    @Override public GetIntegrationResponse getIntegration(GetIntegrationRequest request) {
        known(request.restApiId());
        MethodIntegration integration = methods.getOrDefault(request.resourceId(), Map.of()).get(request.httpMethod());
        if (integration == null) throw NotFoundException.builder().statusCode(404).message("Invalid Method identifier specified").build();
        return GetIntegrationResponse.builder().type(integration.type()).connectionType(ConnectionType.INTERNET).uri(integration.uri()).build();
    }

    @Override public UpdateIntegrationResponse updateIntegration(UpdateIntegrationRequest request) {
        known(request.restApiId());
        var byMethod = methods.get(request.resourceId());
        MethodIntegration integration = byMethod == null ? null : byMethod.get(request.httpMethod());
        if (integration == null) throw NotFoundException.builder().statusCode(404).message("Invalid Integration identifier specified").build();
        PatchOperation patch = request.patchOperations().get(0);
        if (request.patchOperations().size() != 1 || patch.op() != Op.REPLACE || !"/uri".equals(patch.path())) {
            throw new AssertionError("Unexpected integration patch " + request.patchOperations());
        }
        change("updateIntegration " + PATHS.get(request.resourceId()) + " " + request.httpMethod() + " " + patch.value());
        byMethod.put(request.httpMethod(), new MethodIntegration(integration.type(), patch.value()));
        return UpdateIntegrationResponse.builder().uri(patch.value()).build();
    }

    @Override public GetStagesResponse getStages(GetStagesRequest request) {
        known(request.restApiId());
        List<Stage> items = new ArrayList<>();
        stages.forEach((name, deployment) -> items.add(Stage.builder().stageName(name).deploymentId(deployment).build()));
        return GetStagesResponse.builder().item(items).build();
    }

    @Override public CreateDeploymentResponse createDeployment(CreateDeploymentRequest request) {
        known(request.restApiId());
        if (request.stageName() != null && !stages.containsKey(request.stageName())) {
            throw new AssertionError("Deployment to an unknown stage " + request.stageName());
        }
        change(request.stageName() == null ? "createDeployment" : "createDeployment " + request.stageName());
        String deployment = "dep-" + deployments.size();
        deployments.put(deployment, snapshot());
        if (request.stageName() != null) stages.put(request.stageName(), deployment);
        return CreateDeploymentResponse.builder().id(deployment).build();
    }

    @Override public UpdateStageResponse updateStage(UpdateStageRequest request) {
        known(request.restApiId());
        PatchOperation patch = request.patchOperations().get(0);
        if (request.patchOperations().size() != 1 || patch.op() != Op.REPLACE || !"/deploymentId".equals(patch.path())
                || !stages.containsKey(request.stageName()) || !deployments.containsKey(patch.value())) {
            throw new AssertionError("Unexpected stage patch " + request);
        }
        change("updateStage " + request.stageName() + " " + patch.value());
        stages.put(request.stageName(), patch.value());
        return UpdateStageResponse.builder().stageName(request.stageName()).deploymentId(patch.value()).build();
    }

    @Override public String serviceName() { return "test"; }

    @Override public void close() { closed++; }
}

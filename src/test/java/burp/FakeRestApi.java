package burp;

import software.amazon.awssdk.services.apigateway.ApiGatewayClient;
import software.amazon.awssdk.services.apigateway.model.*;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One rotator REST API as API Gateway keeps it, behind the client calls an update makes. An integration change reaches
 * no traffic until a deployment snapshots it: a request through a stage reaches what that stage's deployment holds,
 * while a listing reads the integrations themselves. A method added by put-method has no integration until
 * put-integration gives it one, and API Gateway refuses to deploy an API that holds such a method; an integration may map
 * only the method request parameters its method declares. Records each change call, and fails any whose label starts
 * with a prefix given to {@link #failOn}.
 */
final class FakeRestApi implements ApiGatewayClient {
    static final String ROOT = "root-id";
    static final String PROXY = "proxy-id";
    private static final Map<String, String> PATHS = Map.of(ROOT, "/", PROXY, "/{proxy+}");

    /** The integration a method holds: its type, the URI it sends requests to, and its request parameter mappings. */
    private record MethodIntegration(IntegrationType type, String uri, Map<String, String> requestParameters) {
        MethodIntegration(IntegrationType type, String uri) { this(type, uri, Map.of()); }
    }

    final String id;
    /** Each resource's methods and their integrations; a method put without an integration yet maps to null. */
    private final Map<String, Map<String, MethodIntegration>> methods = new LinkedHashMap<>();
    /** The method request parameters a method added by put-method declares, by "resource method". */
    private final Map<String, Set<String>> declared = new HashMap<>();
    private final Map<String, String> stages = new LinkedHashMap<>();
    private final Map<String, Map<String, Map<String, MethodIntegration>>> deployments = new HashMap<>();
    private final List<String> failing = new ArrayList<>();
    /**
     * Each change call made, as "updateIntegration / GET uri", "putMethod / ANY", "putIntegration / ANY uri",
     * "deleteMethod / ANY", "createDeployment", "createDeployment stage" or "updateStage stage id".
     */
    final List<String> changes = new ArrayList<>();
    /** The last put-method and put-integration requests, or null before the first. */
    PutMethodRequest methodPut;
    PutIntegrationRequest integrationPut;
    int closed;

    /**
     * A REST API made the way the rotator made one for target before it gave the root ANY, with only GET on /, deployed
     * once to each stage.
     */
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

    FakeRestApi without(String resource, String method) {
        methods.get(resource).remove(method);
        deployments.put("dep-0", snapshot());
        return this;
    }

    /** A REST API made the way the rotator makes one for target now, with ANY on / and no GET, deployed to each stage. */
    static FakeRestApi current(String id, String target, String... stageNames) {
        return new FakeRestApi(id, target, stageNames).method(ROOT, "ANY", IntegrationType.HTTP_PROXY, target + "/").without(ROOT, "GET");
    }

    FakeRestApi failOn(String changePrefix) {
        failing.add(changePrefix);
        return this;
    }

    /** The target a GET for path reaches through stage: what the stage's deployment holds, not the integrations. */
    String served(String stage, String path) {
        return served(stage, "GET", path);
    }

    /**
     * The target a request with httpMethod for path reaches through stage, or null when API Gateway answers it itself
     * with its 403 MissingAuthenticationTokenException. A resource's own method for httpMethod takes the request, and its
     * ANY method any other.
     */
    String served(String stage, String httpMethod, String path) {
        var deployed = deployments.get(stages.get(stage));
        var byMethod = deployed.get(path.equals("/") ? ROOT : PROXY);
        MethodIntegration integration = byMethod.containsKey(httpMethod) ? byMethod.get(httpMethod) : byMethod.get("ANY");
        if (integration == null) return null;
        return path.equals("/") ? integration.uri() : integration.uri().replace("{proxy}", path.substring(1));
    }

    /** The uri an integration holds now, deployed or not. */
    String integration(String resource, String method) {
        return methods.get(resource).get(method).uri();
    }

    /** Whether resource holds method now, deployed or not. */
    boolean has(String resource, String method) {
        return methods.get(resource).containsKey(method);
    }

    /** The method request parameter an integration sends the target as its X-Forwarded-For header, or null. */
    String forwardedFor(String resource, String method) {
        return methods.get(resource).get(method).requestParameters().get("integration.request.header.X-Forwarded-For");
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

    @Override public PutMethodResponse putMethod(PutMethodRequest request) {
        known(request.restApiId());
        var byMethod = methods.get(request.resourceId());
        if (byMethod == null) throw NotFoundException.builder().statusCode(404).message("Invalid Resource identifier specified").build();
        if (byMethod.containsKey(request.httpMethod())) {
            throw ConflictException.builder().statusCode(409).message("Method already exists for this resource").build();
        }
        if (!"NONE".equals(request.authorizationType())) throw new AssertionError("Unexpected authorization " + request);
        change("putMethod " + PATHS.get(request.resourceId()) + " " + request.httpMethod());
        methodPut = request;
        byMethod.put(request.httpMethod(), null);
        declared.put(request.resourceId() + " " + request.httpMethod(), Set.copyOf(request.requestParameters().keySet()));
        return PutMethodResponse.builder().httpMethod(request.httpMethod()).build();
    }

    @Override public PutIntegrationResponse putIntegration(PutIntegrationRequest request) {
        known(request.restApiId());
        var byMethod = methods.get(request.resourceId());
        if (byMethod == null || !byMethod.containsKey(request.httpMethod())) {
            throw NotFoundException.builder().statusCode(404).message("Invalid Method identifier specified").build();
        }
        Set<String> parameters = declared.getOrDefault(request.resourceId() + " " + request.httpMethod(), Set.of());
        for (String source : request.requestParameters().values()) {
            if (source.startsWith("method.request.") && !parameters.contains(source)) {
                throw BadRequestException.builder().statusCode(400)
                        .message("Invalid mapping expression parameter specified: " + source).build();
            }
        }
        if (request.type() != IntegrationType.HTTP_PROXY || !"ANY".equals(request.integrationHttpMethod())) {
            throw new AssertionError("Unexpected integration " + request);
        }
        change("putIntegration " + PATHS.get(request.resourceId()) + " " + request.httpMethod() + " " + request.uri());
        integrationPut = request;
        byMethod.put(request.httpMethod(), new MethodIntegration(request.type(), request.uri(), Map.copyOf(request.requestParameters())));
        return PutIntegrationResponse.builder().type(request.type()).uri(request.uri()).build();
    }

    @Override public DeleteMethodResponse deleteMethod(DeleteMethodRequest request) {
        known(request.restApiId());
        var byMethod = methods.get(request.resourceId());
        if (byMethod == null || !byMethod.containsKey(request.httpMethod())) {
            throw NotFoundException.builder().statusCode(404).message("Invalid Method identifier specified").build();
        }
        change("deleteMethod " + PATHS.get(request.resourceId()) + " " + request.httpMethod());
        byMethod.remove(request.httpMethod());
        declared.remove(request.resourceId() + " " + request.httpMethod());
        return DeleteMethodResponse.builder().build();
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
        methods.forEach((resource, byMethod) -> byMethod.forEach((method, integration) -> {
            if (integration == null) throw BadRequestException.builder().statusCode(400).message("No integration defined for method").build();
        }));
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

package burp;

import software.amazon.awssdk.services.apigateway.model.NotFoundException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

/**
 * Delete Gateway in the AWS Gateways table: deletes the selected gateways in AWS, several at once, and takes each one
 * AWS no longer has out of the domain mappings through the same removal step as the MCP deletion: the ones it deleted
 * now, and the ones it reports not found because they were deleted elsewhere.
 */
final class GatewayTableDeletion {
    private static final int MAX_PARALLEL = 8;

    /** A selected row of the AWS Gateways table: its REST API and that API's name. */
    record Gateway(GatewayCleanup.Resource api, String name) {}

    interface Aws {
        /** Returns once AWS accepted the deletion; throws AWS's error when it refused, NotFoundException included. */
        void delete(GatewayCleanup.Resource api) throws Exception;
    }

    /**
     * What a deletion did, one line per gateway naming it: the ones AWS deleted, the ones it no longer had, and the ones
     * that failed, each with its cause.
     */
    record Result(List<String> deleted, List<String> alreadyGone, List<String> failures) {
        /**
         * Whether the deletion ends with its summary dialog: always for several gateways, and for one unless AWS deleted
         * it, which the table and the mappings show already.
         */
        boolean showsSummary() {
            return deleted.size() + alreadyGone.size() + failures.size() > 1 || deleted.isEmpty();
        }

        /** The text of the deletion summary dialog. */
        String summary() {
            var text = new StringBuilder("Deletion complete:\n\nDeleted: " + deleted.size() + " | Already gone: "
                    + alreadyGone.size() + " | Failed: " + failures.size() + "\n");
            if (!alreadyGone.isEmpty()) {
                text.append("\nAlready gone from AWS, so removed from the table and the domain mappings:\n");
                for (String gateway : alreadyGone) text.append("• ").append(gateway).append('\n');
            }
            if (!failures.isEmpty()) {
                text.append("\nFailed deletions:\n");
                for (String failure : failures) text.append("✗ ").append(failure).append('\n');
            }
            return text.toString();
        }
    }

    private final Aws aws;
    private final Consumer<GatewayCleanup.Resource> unmap;
    private final Consumer<GatewayCleanup.Resource> gone;

    /**
     * unmap is the removal step that takes a deleted REST API out of the mappings, saves and shows them. gone is told of
     * each gateway AWS no longer has, deleted now or reported not found, before unmap runs for it.
     */
    GatewayTableDeletion(Aws aws, Consumer<GatewayCleanup.Resource> unmap, Consumer<GatewayCleanup.Resource> gone) {
        this.aws = aws;
        this.unmap = unmap;
        this.gone = gone;
    }

    /** Deletes every gateway and says what became of each. */
    Result delete(List<Gateway> gateways) {
        var result = new Result(Collections.synchronizedList(new ArrayList<>()),
                Collections.synchronizedList(new ArrayList<>()), Collections.synchronizedList(new ArrayList<>()));
        if (gateways.isEmpty()) return result;
        ExecutorService executor = Executors.newFixedThreadPool(Math.min(gateways.size(), MAX_PARALLEL));
        try {
            List<CompletableFuture<Void>> futures = new ArrayList<>();
            for (Gateway g : gateways) futures.add(CompletableFuture.runAsync(() -> deleteOne(g, result), executor));
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).join();
        } finally {
            executor.shutdown();
        }
        return result;
    }

    private void deleteOne(Gateway g, Result result) {
        var api = g.api();
        String label = g.name() + " (" + api.id() + ") - " + api.region();
        List<String> outcome = result.deleted();
        try {
            aws.delete(api);
        } catch (NotFoundException e) {
            // Deleted in the console, by another Burp or by delete_aws_gateways: as gone as one AWS deletes now.
            outcome = result.alreadyGone();
        } catch (Exception e) {
            result.failures().add(label + ": " + e.getMessage());
            return;
        }
        gone.accept(api);
        try {
            unmap.accept(api);
        } catch (RuntimeException e) {
            result.failures().add(label + ": deleted in AWS, but the domain mappings could not be updated (" + e.getMessage()
                    + "); remove it from them by hand");
            return;
        }
        outcome.add(label);
    }
}

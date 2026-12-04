package burp;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * A background MCP job over a fixed list of items. It keeps running after the MCP call returns;
 * callers read snapshots until state is COMPLETE.
 */
final class ProgressJob {
    // MCP clients commonly give up on a tool call after 30–60 seconds; return progress well before that.
    static final int MAX_WAIT_SECONDS = 25;

    private final JsonObject header;
    private final List<JsonObject> heads;
    private final String[] phases;
    private final JsonObject[] outcomes;
    private final JsonObject trailer = new JsonObject();
    private final long startedNanos = System.nanoTime();
    private volatile long finishedNanos;
    private final CompletableFuture<Void> finished = new CompletableFuture<>();

    /** header: fields shown on every snapshot. heads: the identifying fields of each item, in result order. */
    ProgressJob(JsonObject header, List<JsonObject> heads) {
        this.header = header.deepCopy();
        this.heads = heads.stream().map(JsonObject::deepCopy).toList();
        this.phases = new String[heads.size()];
        Arrays.fill(phases, "QUEUED");
        this.outcomes = new JsonObject[heads.size()];
    }

    static Duration waitFor(int waitSeconds, Duration max) {
        if (waitSeconds < 0 || waitSeconds > MAX_WAIT_SECONDS) {
            throw new IllegalArgumentException("Supply waitSeconds from 0 to " + MAX_WAIT_SECONDS + ".");
        }
        Duration wait = Duration.ofSeconds(waitSeconds);
        return wait.compareTo(max) < 0 ? wait : max;
    }

    int size() { return phases.length; }

    boolean isDone() { return finished.isDone(); }

    /** Runs work on a daemon thread. Any item it leaves without an outcome is reported as FAILED InternalError. */
    void start(String threadName, Runnable work) {
        Thread coordinator = new Thread(() -> {
            try {
                work.run();
            } finally {
                synchronized (this) {
                    for (int i = 0; i < outcomes.length; i++) {
                        if (outcomes[i] == null) outcomes[i] = failed(i, "InternalError");
                    }
                }
                finishedNanos = System.nanoTime();
                finished.complete(null);
            }
        }, threadName);
        coordinator.setDaemon(true);
        coordinator.start();
    }

    /** A new outcome for item i, starting with its identifying fields. */
    JsonObject outcome(int i) { return heads.get(i).deepCopy(); }

    JsonObject failed(int i, String error) {
        JsonObject o = outcome(i);
        o.addProperty("status", "FAILED");
        o.addProperty("error", error);
        return o;
    }

    synchronized void phase(int i, String phase) {
        if (outcomes[i] == null) phases[i] = phase;
    }

    synchronized void finish(int i, JsonObject outcome) { outcomes[i] = outcome; }

    /** A field added to snapshots once the job is COMPLETE. */
    synchronized void trailer(String key, JsonElement value) { trailer.add(key, value); }

    String await(Duration wait) {
        try {
            finished.get(Math.max(0, wait.toMillis()), TimeUnit.MILLISECONDS);
        } catch (TimeoutException | ExecutionException ignored) {
            // The snapshot reports whatever has finished so far.
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return snapshot();
    }

    private synchronized String snapshot() {
        boolean complete = finished.isDone();
        JsonObject out = header.deepCopy();
        out.addProperty("state", complete ? "COMPLETE" : "RUNNING");
        int done = 0;
        JsonArray results = new JsonArray();
        for (int i = 0; i < phases.length; i++) {
            if (outcomes[i] != null) {
                done++;
                results.add(outcomes[i].deepCopy());
            } else {
                JsonObject r = outcome(i);
                r.addProperty("status", phases[i]);
                results.add(r);
            }
        }
        out.addProperty("completed", done);
        out.addProperty("total", phases.length);
        long end = complete ? finishedNanos : System.nanoTime();
        out.addProperty("elapsedSeconds", TimeUnit.NANOSECONDS.toSeconds(end - startedNanos));
        out.add("results", results);
        if (complete) trailer.entrySet().forEach(e -> out.add(e.getKey(), e.getValue().deepCopy()));
        return out.toString();
    }

    /** Runs tasks on at most max daemon threads and waits for all of them. */
    static void runAll(List<Runnable> tasks, int max, String threadName) {
        if (tasks.isEmpty()) return;
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(max, tasks.size()), r -> {
            Thread t = new Thread(r, threadName);
            t.setDaemon(true);
            return t;
        });
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (Runnable task : tasks) futures.add(pool.submit(task));
            for (Future<?> f : futures) awaitUninterruptibly(f);
        } finally {
            pool.shutdown();
        }
    }

    // Once AWS work has started every item must report an outcome, so waiting ignores interrupts.
    private static void awaitUninterruptibly(Future<?> future) {
        boolean interrupted = false;
        try {
            while (true) {
                try {
                    future.get();
                    return;
                } catch (InterruptedException e) {
                    interrupted = true;
                } catch (ExecutionException e) {
                    return;
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }
}

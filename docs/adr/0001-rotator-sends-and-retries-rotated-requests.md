# The rotator sends rotated requests itself and retries them on another gateway

Status: accepted. The root cause of issue #4 is not confirmed yet; the live checks below decide it.

About one rotated request in six came back as Burp's own error page, and we could not tell from the code which of
four causes produced it. So the rotator no longer leaves the send to Burp. It sends each rotated request through a
gateway itself (`GatewayDispatcher`, with Burp's `sendRequest` behind its `Sender`). When no answer comes back, it
tries another gateway of the same mapping, up to 3 in all. When none answers, the client gets a 502 that names every
gateway tried. This covers three of the four causes without knowing which one it was. The fourth, a data race on a
mapping's gateway list, is fixed on its own.

## What was seen

- Seen on 2026-12-04, on a build of `main` (facafca) with Burp's upstream HTTP/2 off. 10 mapped domains got 20
  sequential requests each, with the 10 domains in parallel. 35 of the 200 requests came back within about 35 ms as
  Burp's own page: `HTTP/1.1 200 OK`, 1,322 bytes, body `Error An unknown error occurred.`, and no API Gateway headers.
  Every domain was hit, 1 to 6 times in 20. Rotated requests that worked took 1 to 4 s and carried `x-amzn-RequestId`.
  An earlier session saw about 1 in 8.
- On 2026-12-07 a Chromium page load of a mapped single-page app sent 48 script and style requests at once. 13 of
  them got no response in Burp's history, and the app never started. With the mapping paused, the page loaded.
- At 35 ms the failure is faster than any complete round trip through a gateway, so those requests most likely never
  completed an exchange upstream. The rotator's handler had no code path that makes a response, and it logged nothing.

## Hypotheses, most likely first

1. **Burp failed the upstream leg of the rewritten request and showed its generic page, with no retry (about 45%).**
   Rotation sends every mapped domain's traffic to the same few gateway hosts. Burp's connection reuse and concurrency
   per host are then far higher than with mappings paused, so a reused connection that the far end has closed, or an
   unmapped connection-level error, fails a share of requests fast. Against it: Burp usually names network errors.
2. **The upstream proxy hop (about 20%).** This machine's Burp user config has an enabled upstream-proxy rule for
   destination `*` to a remote HTTP proxy. If the running Burp uses it, every gateway request is a CONNECT through that
   proxy. Rotation opens tunnels to about 16 gateway hosts where a paused mapping needs one, so a per-client limit
   on the proxy would quickly fail a share of tunnels.
3. **An exception thrown from the rotator's handler (about 20%).** `DomainConfig`'s gateway list was a plain
   `ArrayList`. Swing's event thread edited it (UI, MCP gateway administration, project load) while Burp's request
   threads read it. A pick that overlapped an edit could throw `ArithmeticException` or `IndexOutOfBoundsException`
   (round robin over a list that shrank or emptied), `IllegalArgumentException` (random or weighted over an empty
   list), or a `NullPointerException` from a torn read. What Burp shows when a handler throws is not documented.
4. **One bad gateway in the mapping (about 15%).** About 1 in 6 to 1 in 8 looks like 1/N of a mapping. But under the
   default round robin, one dead gateway would cost every domain the same 20/N ± 1 requests, and the observed 1 to 6
   per domain looks random. That fits only RANDOM or WEIGHTED, or several flaky gateways.

Static analysis cannot rank these further: Burp's proxy engine is obfuscated, and a scan of the jar did not find the
page text.

## Decision

- **The rotator sends and retries (covers 1, 2 and 4).** The rotator sends the rewritten request itself and answers the
  client with `RequestToBeSentAction.spoof`, as the #1 change did. That puts the outcome of every send in its hands,
  whatever made it fail. A failure counts as an attempt with no answer: the sender threw, returned nothing, timed
  out, or, through an `execute-api` stage URL, returned a response without API Gateway's request id. Every response
  from API Gateway carries one (`x-amzn-RequestId` from a REST API, `apigw-requestid` from an HTTP API), and Burp's
  error page does not, because it is unclear whether `sendRequest` reports a failed send by throwing, by returning
  no response, or by returning its own page as a 200. A gateway URL that is not an `execute-api` stage URL (a custom
  domain name, an HTTP API's default stage, another proxy) says nothing of its headers, so any response through it is
  its answer and is never retried. Each retry goes to a different gateway of the same
  mapping, picked by the mapping's strategy from one snapshot of its gateway list. A transient upstream failure (1, 2)
  then costs one more attempt, and a dead gateway (4) is passed over.
- **Gateway responses are final.** Any response from API Gateway, a 5xx included, goes to the client unchanged.
  Sending it again could repeat a non-idempotent request that the target already ran.
- **502, never 200, never un-rotated.** When every attempt fails, the client gets `502 Bad Gateway` in its own HTTP
  version, `text/plain`, naming AWS IP Rotator and each gateway tried as API id (region) with its error. A mapping
  that has no gateway left to use when the request is handled also gets the 502, not a pass-through to the real
  target. Each failed attempt is logged to Burp's extension error log with the domain, attempt k/N, API id, region
  and cause.
- **An empty mapping blocks.** With the master switch on, a request to a mapping that is on but has no gateways gets
  the same 502, saying the mapping has no gateways, and one line in the error log names the domain. It is never sent,
  so a mapping emptied by mistake cannot leak requests from the operator's own address. To reach the target directly,
  pause or remove the mapping: a paused mapping, and every mapping while the master switch is off, passes requests
  through unchanged. MCP reports such a mapping as not `effective`, as it rotates nothing.
- **A thread-safe gateway list (fixes 3).** `DomainConfig` keeps its gateways in a `CopyOnWriteArrayList`, and its
  strategy in a volatile field. A request takes one snapshot and picks from it; round robin uses `Math.floorMod`, so an
  edit made meanwhile can neither throw nor skew the pick. A fault while picking still ends in a 502.

## Consequences

- A request that fails on every gateway takes up to 3 attempts. One that times out on each holds a Burp thread for up
  to 3 × 60 s (API Gateway itself gives up on a target after 29 s and answers 504, which is final).
- A timeout, or Burp's page after a partial exchange, may follow a request that did reach the target, so in those
  rare cases the retry can repeat it. We accept that so the client never gets a false 200.
- Through a gateway URL that is not an `execute-api` stage URL, the request-id check does not apply: Burp's error page
  coming back through one is relayed as its answer, not retried.
- On a Burp older than 2026.4 the extension can only hand the rewritten request back to Burp. It never sees the
  outcome there, so there is no retry and no 502. A request it cannot route, its mapping empty included, is sent to
  `aws-ip-rotator.invalid`, a host that never resolves.

## Live checks that confirm the cause, in order

1. **Upstream proxy (2).** In the live Burp, open Settings > Network > Connections > Upstream proxy servers, at both
   user and project level, and note whether the `*` rule to the remote proxy is enabled.
2. **Repeat the 10 × 20 run on this build**, with a mapping of 16 working gateways. Expect no Burp error page and no
   502. Then read Extensions > AWS IP Rotator > Errors. Each failed attempt is one line, so count them and read
   their causes and gateways:
   - `not an API Gateway response` or a network exception spread over every gateway: an upstream-leg failure (1 or 2).
   - Failures that cluster on one or two API ids: a bad gateway (4). Confirm with `test_aws_gateways` on those
     gateways.
   - No failed attempts at all, while the old build still fails under the same load: the failure was in Burp's send
     after `continueWith` (1 or 2, on Burp's proxy connection path), or the race (3).
3. **Toggle the `*` upstream proxy rule** (only if step 1 found it enabled) and repeat step 2. If failed attempts drop
   to zero with the rule off, the cause was the proxy hop (2). If they stay, it was Burp's own upstream leg (1).
4. **Rule the race in or out (3).** Run the old build (facafca) under the same load with no mapping edits: no UI
   changes, no MCP `addCreatedToMapping`/`removeFromMappings`, and no project load. Watch Extensions > Errors for
   `ArithmeticException`, `IndexOutOfBoundsException`, `IllegalArgumentException` or `NullPointerException` from
   `AwsIpRotatorHttpHandler`. If the Burp pages still appear and there are no such traces, it was not the race.
5. **Browser.** Load the mapped single-page app in Chromium through the proxy. All 48 assets load, none gets a
   502, and the Errors tab shows any retries that were needed.

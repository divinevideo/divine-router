# Divine Router — Bunny Edge Scripting Port (Evaluation)

Deno/TypeScript port of `divine-router` (`src/main.rs`) for evaluating **Bunny Edge Scripting** as a lower-cost replacement for Fastly Compute.

> **Production isolation:** This directory is additive and does not modify the live Fastly Compute build (`src/main.rs`, `fastly.toml`, `scripts/deploy.py`).

## Entrypoints

| File | Mode | When to use |
| --- | --- | --- |
| `src/main.ts` | **Standalone Edge Script** (`BunnySDK.net.http.serve`) | Dashboard preview or local testing of the full multi-backend router, including WebFinger, NIP-05, ATProto DID, and profile routing. |
| `src/middleware.ts` | **Pull Zone Middleware** (`BunnySDK.net.http.servePullZone`) | API traffic. `onClientRequest` runs before cache lookup and proxies kind-10019 payment lookups and Rooms history directly. |
| `src/dev_server.ts` | Local Deno HTTP server | Local verification using `../kv_usernames.json`. |

## Local Verification

```bash
cd bunny
deno task check
deno task test
```

Run locally against live upstreams with the local username fixture:

```bash
# Test exact api.divine.video routing locally:
PUBLIC_HOST_OVERRIDE=api.divine.video deno task dev

# Or test full host routing by passing explicit Host headers:
deno task dev
curl -H 'Host: rabble.divine.video' http://127.0.0.1:8787/.well-known/nostr.json?name=_
curl -H 'Host: api.divine.video' http://127.0.0.1:8787/api/videos
```

## API Pull Zone setup (`api.divine.video` on Bunny)

`api.divine.video` has **zero Fastly backend or KV dependencies**. Its upstreams include `relay.divine.video`, `relay2.divine.video`, `api-relay-prod.divine.video`, `sounds.divine.video` and `chat-relay.divine.video`.

1. **Create a Pull Zone Middleware Edge Script** from `src/middleware.ts` with default origin `https://relay.divine.video`. Use the local standalone server for comparison.
2. **Set staging environment variable** (staging only — remove before production cutover if sharing the Pull Zone across multiple hosts):
   - `PUBLIC_HOST_OVERRIDE=api.divine.video` so requests arriving on `*.bunny.run` or `*.b-cdn.net` execute the exact `api.divine.video` routing rules (`mobile_api`, `sound_proxy`, `funnelcake_api`, `chat_api`).
3. **Configure the fronting Bunny Pull Zone** to match Fastly's cache contract:
   - **Network Tier:** Standard (global PoPs covering North America, Europe, Asia-Pacific, and Oceania).
   - **Serve Stale:** Enable `UseStaleWhileUpdating` (`stale-while-revalidate`) and `UseStaleWhileOffline` (`stale-if-error`).
   - **Request Coalescing:** Enable to collapse concurrent cache misses against ClickHouse.
   - **Cache-Control / Smart Cache:** Honor origin `Cache-Control` / `CDN-Cache-Control` for `application/json` (do not restrict caching to static extensions).
   - **Run script before cache:** Enable [before-cache execution](https://bunny.net/docs/scripting/before-cache). The deploy script verifies this setting before retiring the legacy nutzap URL rule. The client hook uses the same parsed request and path predicates as the Bunny proxy. It fetches kind-10019 data and Rooms history directly, bypassing cached copies, stale fallback, and Pull Zone request coalescing. The hook also rejects blocked Reflectionbot requests before cache lookup. For public cacheable GETs on the apex sites and Funnelcake API paths, it removes the five standard campaign fields (`utm_source`, `utm_medium`, `utm_campaign`, `utm_term`, `utm_content`), `fbclid` and `gclid` from the request used for cache lookup and forwarding. The browser URL stays intact. Verify a warmed `/api/videos?limit=5` also hits with `&utm_source=test` while a different limit stays separate.
   - **Edge Rules (pre-cache bypasses, essential for Middleware mode):** `bunny/deploy_bunny.py` creates and reconciles these (rules prefixed `divine-router:`); the script is the source of truth.
     - Bypass cache when the `Authorization` or `X-Pubkey` request header is present, and mark those responses `Cache-Control: private, no-store`.
     - Bypass cache for scraper and assistant User-Agents using case-insensitive Lua patterns. The script still decides whether a request is blocked and applies the host, method, and path exceptions.
     - Disable request coalescing for scraper, assistant, search and social User-Agents so their origin responses are not shared with other client classes in flight.
     - Bypass cache for caller-specific recommendations (`/api/users/*/recommendations` with `followed_hashtags`, `preferred_languages`, or `seed`).
     - Bypass cache for candidate hosts (`api2.divine.video`, `relay2.divine.video`).
     - Bypass cache for `/.well-known/*`, `/ap`, `/ap/*`, `/nodeinfo`, `/nodeinfo/*`, `/api/docs*`.
     - Bypass cache for the exact mobile API routes (`/v1/account/moderation-status`, `/v1/minor-review-cases/greenlight`, `/v1/minor-review-cases/*/parent-contact`, `/v1/minor-review-cases/*/parent-consent`, `/api/zendesk/pre-auth`).
     - Bypass cache for the sound proxy routes (`/api/sounds/providers`, `/api/sounds/trending`, `/api/sounds/*/videos`).
     - Bypass cache for short links (`/l`, `/l/*`, `/api/links`, `/api/links/*` on `divine.video` and `www.divine.video`).
     - Bypass cache for non-`GET` methods (`POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`) and `HEAD`.
4. **Before production without `PUBLIC_HOST_OVERRIDE`:** verify on hosted Bunny that `onClientRequest` and `onOriginRequest` see the incoming `Host` header. Bunny documents the middleware request URL as the origin URL, so the client hook needs the incoming header to identify the public API host. Also verify that `onOriginResponse` receives the rewritten origin request carrying the router-set `X-Original-Host`. Set `ROUTER_HOP_TOKEN` (a random secret, set in the Bunny dashboard rather than on the `deploy_bunny.py` command line) so the hop marker matches across isolates. Run the Pull Zone probe afterwards to verify native `HIT`s across `Accept-Encoding` variants.
5. **Web and profile prerequisites for `divine.video` and `*.divine.video`**
   - For direct username reads, deploy [the matched-handle lookup](https://github.com/divinevideo/divine-name-server/pull/134) first. Confirm an active fixture returns its stored `username_canonical`, public key and relay hints, a missing fixture returns HTTP 404 with `application/json` and `"ok": false`, and only a ready AT Protocol identity returns a DID. A plain 404 means the endpoint is unavailable.
   - Set `USERNAME_SOURCE=name-server` on the wildcard middleware. This takes precedence over database settings. The router calls `https://names.divine.video/api/username/lookup/<name>` for profiles, NIP-05, WebFinger and AT Protocol discovery. The name server owns alias resolution. Unknown nonempty settings or an explicit `database` setting without both database credentials prevent the script from starting and affect all routes. Leaving the setting unset keeps automatic database selection.
   - Keep syncing usernames to Fastly KV. The web origin reads that store to render profile pages, including when the edge uses direct name-server lookups.
   - Before changing DNS, check each route and hostname isolation on a test zone. Verify Unicode and Punycode spellings and a dotted alias produce the same WebFinger subject, profile URL and actor ID as their matched handles. WebFinger returns an uncached 503 for an old response missing the handle and 404 for a handle that cannot route to a profile subdomain. Lookup outages return an uncached 503 with `Retry-After: 5`.
   - Use an uncached fixture to verify the rendered profile matches the public key returned by NIP-05. Fetch the advertised ActivityPub actor with `Accept: application/activity+json` and verify the returned actor ID matches.
   - Alternatively, provision a replicated **Bunny Database** (`usernames` table), set `BUNNY_DB_URL` + `BUNNY_DB_TOKEN`, and sync writes from `divine-name-server`. To roll back from direct lookups, switch traffic back to the previous router before removing `USERNAME_SOURCE` unless that replica is current.
   - For wildcard `*.divine.video` TLS while DNS remains on Cloudflare, automate ACME DNS-01 cert upload via the Bunny Pull Zone API (or move DNS to Bunny DNS for native wildcard Let's Encrypt).

### Prepare an isolated web Pull Zone

Replace `WEB_ZONE_NAME` with the name of a dedicated middleware script and a
same-named Pull Zone with only its
system hostname. The origin must be the HTTPS web backend from
`src/router.ts`. This keeps the existing web renderer on Fastly for cache
misses. Keep the API and media on their own zones.

From the repository root, the following command **updates the isolated zone
and publishes the middleware**. It leaves public DNS and certificates alone.

```bash
(cd bunny && deno task bundle:middleware)
python3 bunny/deploy_bunny.py --name WEB_ZONE_NAME --mode middleware \
  --bundle bunny/dist/middleware.js --prepare-web
```

The command clears the preview hostname override, selects direct name-server
lookups, sets the web origin and enables TLS verification. It checks hostname
and query isolation, pre-cache execution, managed rule enablement and the
saved script variables before publishing. A failed check can leave partial
settings on the isolated zone. Inspect the reported setting and correct it
before retrying. Once a custom hostname is attached the command refuses to run.
On web zones the deployment helper also sets `Cache-Control: private, no-store`
on discovery, ActivityPub, docs and short-link bypasses. A zero cache time alone
can produce `public, max-age=0` downstream.

Before moving a hostname, save its DNS records and TTL. Verify the system
hostname first, then provision the intended hostname and certificate separately.
Use `curl --connect-to` to send the actual public hostname and TLS server name
to Bunny before changing DNS. Run this check once the apex certificate is in place.

```bash
curl --connect-to divine.video:443:WEB_ZONE_NAME.b-cdn.net:443 \
  --compressed -D - -o /dev/null https://divine.video/
```

Compare the apex, www redirect including query, a profile, a missing handle,
and the identity routes above against the current edge. Check that a repeated
versioned asset gives a native HIT with identical decoded bytes. Compare HTML
latency separately. Browser and crawler templates vary by client class and stay
uncached. Verify short links and payment discovery without following redirects.
Move only verified names. Preserve explicit API, media, relay and login records.
To roll back, restore each changed DNS record and verify the previous responses
before disconnecting the zone.

### Deploying API middleware

Bundle, then deploy with `bunny/deploy_bunny.py` (reads `BUNNY_API_KEY` or `~/.config/divine-cdn/bunny-api-key`; never prints it):

```bash
cd bunny && deno task bundle && deno task bundle:middleware && cd ..
python3 bunny/deploy_bunny.py --name divine-router-api-middleware --mode middleware \
  --bundle bunny/dist/middleware.js --origin https://relay.divine.video \
  --env PUBLIC_HOST_OVERRIDE=api.divine.video
```

Use a dedicated middleware script per Pull Zone. Publishing updates every attached zone, and the deploy helper manages one Pull Zone at a time. The helper checks the bundle for the client hook and confirms the attachment before updating variables or publishing. It then applies the Pull Zone settings and Edge Rules above.

Use middleware for hosted API traffic. For a cached standalone setup, move traffic to a middleware Pull Zone before adopting this revision. Use the Bunny dashboard preview or the local Deno server for standalone testing. Bunny's public script URLs are [backed by Pull Zones](https://bunny.net/docs/domains#edge-scripting).

The Funnelcake origin must include [kind-10019 support](https://github.com/divinevideo/divine-funnelcake/pull/1776). Its `/api` HTTPRoute has no URL rewrite. Axum expects literal `api`, `users`, and `events` segments separated by single slashes and percent-decodes the path parameters. Kind spellings such as `010019`, `+10019`, `%2B10019`, and `%31%30%30%31%39` select the same payment route.

In staging, exercise a prepopulated fresh and expired payment URL with an origin `503`. Both requests should return `503` and `no-store`. Include an encoded kind, a dot-segment spelling, and a query string. Verify that repeated slashes and a kind such as `11019` pass through the client hook, and that kind `10002` and video-zap reads still produce native cache hits. This also verifies the hosted hook runs at the configured phase.

When [rolling back a Bunny deployment](https://bunny.net/docs/scripting/deployments), select a revision with the client hook. Before rolling back to an older revision without the hook, restore a Pull Zone bypass for payment lookups or move payment traffic to Fastly.

## Deliberate differences from Fastly

These are intentional and covered by `bunny/src/router_test.ts`:

- **Cache directives.** The 30s API fallback TTL and the `stale-if-error` pin go into `CDN-Cache-Control`. The fallback also sets `s-maxage` in the client-visible `Cache-Control` for shared caches without changing browser `max-age`. `Surrogate-Control` is stripped, as Fastly does; its TTL can also be copied into `s-maxage`.
- **Fallback statuses.** The fallback TTL applies only to 200, 203, 204, 206, 300, 301, 404 and 410. Fastly's hook runs for every non-5xx; here 400, 401, 403, 429 and 302 are never given a TTL.
- **Uncacheable wins over Surrogate-Control.** An origin `Cache-Control: private`, `no-store` or `no-cache` is never stored, even when `Surrogate-Control` sets a TTL.
- **Set-Cookie.** A response that sets a cookie gets `no-store` in both `Cache-Control` and `CDN-Cache-Control`, even if the origin marked it public.
- **Pass routes.** Standard `Pass` sets `Cache-Control: no-store`, or `private, no-store` for authorized requests and origin-private responses. The shared helper sets `CDN-Cache-Control: no-store` and strips `Surrogate-Control`, `Surrogate-Key`, `CDN-Tag`, and `Expires`. Some origin responses reaching that helper from the cacheable branch retain an existing client `private`, `no-store`, or `no-cache` directive. Strict-TV `Pass` uses its dedicated response policy and retains origin `Expires`. Fastly applies the same standard no-store headers to LNURL-pay discovery and kind-10019 payment responses.
- **Authenticated requests in middleware mode.** Any response to a request with `Authorization` is marked `private, no-store`, matching the Pull Zone Edge Rule. Standalone mode keeps `src/main.rs` behavior (non-API routes stay cacheable per origin headers); behind a Pull Zone the same Edge Rule applies the stamp there too.
- **Stale-if-error pin.** On eligible cacheable API and RSS routes (excluding pass routes such as `/api/users/{pubkey}/events/10019`), the 24h `stale-if-error` replaces any origin value in `CDN-Cache-Control`, as Fastly's `set_stale_if_error` does.
- **Chat room history.** `GET /api/rooms/events` on `api.divine.video` goes to the exact same path on `chat-relay.divine.video`, where it returns signed, encrypted room events. The before-cache hook fetches the origin directly and marks replies `no-store`, so an outage cannot cause Bunny to replay a removed message. Only Bunny has this route. Clients using it need a relay fallback if the API is unavailable or traffic rolls back to Fastly. Install the exact-path tunnel rule before deploying the edge route.
- **Standalone decompression.** Deno's `fetch` decodes gzip and br bodies (unless the upstream `Accept-Encoding` is exactly `identity`) but keeps `Content-Encoding` and the compressed `Content-Length`. The Standalone handler drops both so clients get a correctly labelled body, which the serving layer may re-compress. Confirm on Bunny's runtime before relying on Standalone mode; `fetchDecodesBodies: false` turns this off.

## Known limitations

- `UseStaleWhileOffline` is zone-wide. Non-API routes opt out with `stale-if-error=0` in `CDN-Cache-Control`; whether Bunny honors that header-level opt-out is unverified.
- `deploy_bunny.py --env KEY=VALUE` puts values in the process argument list. Pass secrets such as `BUNNY_DB_TOKEN` through the Bunny dashboard or an environment-scoped secret instead.
- Phase 2 database mode only: a Bunny Database outage makes each lookup wait up to the 5s timeout and then 404. When `USERNAME_SOURCE` is unset, missing database credentials select an empty store. Set `USERNAME_SOURCE=database` to require both credentials at startup.

## A/B Benchmarking Against Fastly

From any host or regional GCE VM (`us-central1`, `asia-northeast1` Tokyo, `europe-west2` London, `australia-southeast1` Sydney):

```bash
python3 scripts/probe_router_edge.py \
  --edge fastly=https://api.divine.video \
  --edge bunny=https://api-bunny-test.divine.video \
  --path /api/videos \
  --path "/api/videos?limit=20" \
  --baseline fastly \
  --region us-central1 \
  --iterations 20 \
  --json /tmp/router-probe-us-central1.json
```

The probe measures and verifies:
- Separate DNS+TCP+TLS connect time vs. established-connection p50/p95/p99 TTFB.
- `Accept-Encoding` cache fragmentation across `br`, Chrome (`gzip, deflate, br, zstd`), Dart (`gzip`), and `gzip, deflate`.
- `Authorization` header cache bypass (`BYPASS` / `MISS`, never `HIT`; a missing cache-status header fails).
- The probe exits non-zero when a non-baseline edge fails the latency verdict, the `Authorization` check, or the `Accept-Encoding` dedup check (every variant must be a cache `HIT`).
- Cold cache miss latency and JSON payload shape parity against Fastly.

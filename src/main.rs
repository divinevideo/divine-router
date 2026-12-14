// ABOUTME: Divine Router - Fastly edge router for wildcard subdomains
// ABOUTME: Routes username.divine.video to profiles, passes through system subdomains

use fastly::http::request::SendErrorCause;
use fastly::http::{CandidateResponse, HeaderName, HeaderValue, StatusCode, Url, header};
use fastly::kv_store::KVStore;
use fastly::{Error, Request, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::Duration;

const MAIN_BACKEND: &str = "main_site";
const BLOSSOM_BACKEND: &str = "blossom";
const INVITE_BACKEND: &str = "invite_service";
const FUNNELCAKE_API_BACKEND: &str = "funnelcake_api";
const CANDIDATE_API_BACKEND: &str = "funnelcake_candidate";
const MOBILE_API_BACKEND: &str = "mobile_api";
const SOUND_PROXY_BACKEND: &str = "sound_proxy";
const ACTIVITYPUB_BACKEND: &str = "activitypub_gateway";
const SHORTENER_BACKEND: &str = "link_shortener";
const SHORTENER_BACKEND_HOST: &str = "vaguely-robust-ant.edgecompute.app";
const NAME_SERVER_BACKEND: &str = "name_server";
const NAME_SERVER_BACKEND_HOST: &str = "names.divine.video";
const KV_STORE_NAME: &str = "divine-names";
const CANONICAL_API_HOST: &str = "api.divine.video";
const CANONICAL_LNURLP_HOST: &str = "divine.video";
const CANONICAL_WEBFINGER_DOMAIN: &str = "divine.video";
const STRICT_TV_POLICY_HEADER: &str = "x-divine-tv-policy";
const STRICT_TV_POLICY: &str = "strict-v1";
const STRICT_TV_SURROGATE_KEY: &str = "strict-tv";
const STRICT_TV_MAX_AGE: Duration = Duration::from_secs(30);
const OWNED_APEX_DOMAINS: &[&str] = &["divine.video", "dvines.org"];
const RETIRED_SYSTEM_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
const RETIRED_SYSTEM_BODY: &str = "Gone\n";
const BLOCKED_SCRAPER_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
const BLOCKED_SCRAPER_BODY: &str = "Forbidden\n";
const BLOCKED_SCRAPER_CACHE_CONTROL: &str = "private, no-store";
const CLIENT_CLASS_HEADER: &str = "x-divine-client-class";

/// Search engine user-agent substrings used for the router's client class.
/// Update the fallback list in `divine-web/compute-js/src/searchCrawler.js`
/// when changing the search classification.
const SEARCH_CRAWLER_PATTERNS: &[&str] = &[
    "googlebot",
    "bingbot",
    "yandexbot",
    "duckduckbot",
    "baiduspider",
    "applebot",
];

/// Social preview user-agent substrings used for the router's client class.
/// Update the fallback list in `divine-web/compute-js/src/index.js` when
/// changing the social classification.
const SOCIAL_CRAWLER_PATTERNS: &[&str] = &[
    "facebookexternalhit",
    "twitterbot",
    "linkedinbot",
    "slackbot",
    "discordbot",
    "telegrambot",
    "whatsapp",
    "signal",
    "embedly",
    "quora link preview",
    "showyoubot",
    "outbrain",
    "pinterestbot",
    "pinterest/0.",
    "vkshare",
    "w3c_validator",
    "facebot",
    "ia_archiver",
];

/// Coarse client classification stamped on `X-Divine-Client-Class` for
/// `MAIN_BACKEND` (`divine-web`) so responses can `Vary: X-Divine-Client-Class`
/// instead of fragmenting Fastly's cache on arbitrary `User-Agent` strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientClass {
    Browser,
    Search,
    Social,
}

impl ClientClass {
    fn as_str(self) -> &'static str {
        match self {
            ClientClass::Browser => "browser",
            ClientClass::Search => "search",
            ClientClass::Social => "social",
        }
    }
}

/// Classify an incoming `User-Agent` into `search`, `social`, or `browser`
/// using the same case-insensitive substring matching and precedence as
/// `divine-web`: search engines take precedence over social unfurlers so
/// search crawlers receive full edge-rendered pages where configured.
fn classify_client_class(user_agent: Option<&str>) -> ClientClass {
    let Some(ua) = user_agent else {
        return ClientClass::Browser;
    };
    if ua.is_empty() {
        return ClientClass::Browser;
    }
    let normalized = ua.to_ascii_lowercase();
    if SEARCH_CRAWLER_PATTERNS
        .iter()
        .any(|pattern| normalized.contains(pattern))
    {
        ClientClass::Search
    } else if SOCIAL_CRAWLER_PATTERNS
        .iter()
        .any(|pattern| normalized.contains(pattern))
    {
        ClientClass::Social
    } else {
        ClientClass::Browser
    }
}

/// Known AI training and aggressive SEO scraper user-agent tokens blocked at
/// this router before forwarding to a backend.
///
/// Legitimate search engines (`Googlebot`, `Bingbot`, `DuckDuckBot`, `Applebot`
/// without `-Extended`, `YandexBot`) and social link-preview crawlers
/// (`facebookexternalhit`, `Twitterbot`, `Slackbot`, `Discordbot`, `TelegramBot`,
/// `WhatsApp`, `Signal`, `LinkedInBot`, `Pinterest`, `Pinterestbot`, `ShowYouBot`)
/// are intentionally NOT in this list.
const BLOCKED_SCRAPER_USER_AGENTS: &[&str] = &[
    "gptbot",
    "claudebot",
    "anthropic-ai",
    "bytespider",
    "amazonbot",
    "meta-externalagent",
    "facebookbot",
    "googleother",
    "googleother-image",
    "googleother-video",
    "ccbot",
    "petalbot",
    "semrushbot",
    "ahrefsbot",
    "mj12bot",
    "dotbot",
    "dataforseobot",
    "blexbot",
    "diffbot",
    "applebot-extended",
    "scrapy",
    "imagesiftbot",
    "youbot",
    "cohere-ai",
    "cohere-training-data-crawler",
    "ai2bot",
    "ai2bot-dolma",
    "timpibot",
    "omgilibot",
    "webzio-extended",
    "deepseekbot",
    "pangubot",
];

/// AI assistant and search fetchers allowed to read the static `/llms.txt`
/// guide (`GET`/`HEAD`) while remaining blocked from crawling the catalog and
/// API, matching `divine-web/public/robots.txt`.
const ASSISTANT_GUIDE_ONLY_USER_AGENTS: &[&str] = &[
    "chatgpt-user",
    "oai-searchbot",
    "claude-web",
    "claude-user",
    "claude-searchbot",
    "meta-externalfetcher",
    "perplexitybot",
];

fn user_agent_matches_any_token(user_agent: &str, tokens: &[&str]) -> bool {
    user_agent
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .filter(|segment| !segment.is_empty())
        .any(|segment| {
            tokens
                .iter()
                .any(|token| segment.eq_ignore_ascii_case(token))
        })
}

fn is_blocked_scraper_user_agent(user_agent: &str) -> bool {
    // Match Reflectionbot inside product strings without widening the other token rules.
    const REFLECTIONBOT: &[u8] = b"reflectionbot";
    user_agent
        .as_bytes()
        .windows(REFLECTIONBOT.len())
        .any(|part| part.eq_ignore_ascii_case(REFLECTIONBOT))
        || user_agent_matches_any_token(user_agent, BLOCKED_SCRAPER_USER_AGENTS)
}

fn is_assistant_guide_only_user_agent(user_agent: &str) -> bool {
    user_agent_matches_any_token(user_agent, ASSISTANT_GUIDE_ONLY_USER_AGENTS)
}

/// Static legal, about, and informational pages on the owned web hosts
/// (`divine.video`, `www.divine.video`, `dvines.org`, `www.dvines.org`).
/// App-store policy checks and assistant fetchers load these with crawler user
/// agents such as `GoogleOther` or `ChatGPT-User`. `divine-web` serves them as
/// static HTML or edge 301 redirects to `about.divine.video` with no origin or
/// ClickHouse queries.
const STATIC_PUBLIC_INFO_PATHS: &[&str] = &[
    // Legal and compliance
    "/safety",
    "/terms",
    "/privacy",
    "/dmca",
    "/delete-account",
    // About, press, and news (301 redirects to about.divine.video)
    "/about",
    "/press",
    "/news",
    "/media-resources",
    "/news/vine-revisited",
    // Product descriptions, help, FAQ, and family guides
    "/faq",
    "/services",
    "/support",
    "/authenticity",
    "/human-created",
    "/proofmode",
    "/open-source",
    "/kids",
    "/age-review",
    "/download",
    "/exit",
    "/account-portability",
    "/get-embed",
    "/merch",
    "/supporters",
    "/family",
    "/family/talking-to-your-teen",
    "/family/media-plan",
    "/family/when-something-goes-wrong",
    "/family/safety-tools",
];

fn is_static_public_info_path(path: &str) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    STATIC_PUBLIC_INFO_PATHS.contains(&path)
}

fn is_owned_web_host(hostname: &str) -> bool {
    let bare = hostname
        .get(..4)
        .filter(|prefix| prefix.eq_ignore_ascii_case("www."))
        .and_then(|_| hostname.get(4..))
        .unwrap_or(hostname);
    is_owned_apex_domain(bare)
}

fn is_scraper_exempt_path(host: &str, path: &str) -> bool {
    if path.split('/').any(|segment| segment == "..") {
        return false;
    }
    let hostname = host.split(':').next().unwrap_or(host);
    path.starts_with("/.well-known/")
        || (path == "/robots.txt" && !matches!(classify_host(host), HostType::Username(_)))
        || (is_owned_apex_domain(hostname) && is_activitypub_path(path))
        || (is_owned_web_host(hostname) && is_static_public_info_path(path))
}

fn is_assistant_guide_request(method: &str, path: &str) -> bool {
    path == "/llms.txt"
        && (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
}

fn should_block_scraper_for_host(
    host: &str,
    method: &str,
    path: &str,
    user_agent: Option<&str>,
) -> bool {
    if method.eq_ignore_ascii_case("OPTIONS") || is_scraper_exempt_path(host, path) {
        return false;
    }
    let Some(ua) = user_agent else {
        return false;
    };
    if is_blocked_scraper_user_agent(ua) {
        return true;
    }
    if is_assistant_guide_only_user_agent(ua) {
        return !is_assistant_guide_request(method, path)
            || matches!(classify_host(host), HostType::Username(_));
    }
    false
}

fn blocked_scraper_response() -> Response {
    Response::from_status(StatusCode::FORBIDDEN)
        .with_header(header::CONTENT_TYPE, BLOCKED_SCRAPER_CONTENT_TYPE)
        .with_header(header::CACHE_CONTROL, BLOCKED_SCRAPER_CACHE_CONTROL)
        .with_header(header::VARY, "User-Agent")
        .with_body(BLOCKED_SCRAPER_BODY)
}

/// Pins eligible API and RSS stale reuse at the edge for 24 hours.
///
/// This matches Funnelcake's intended cache contract without depending on its
/// deployment state or Fastly defaults. Coordinate changes with origin policy.
const EDGE_STALE_IF_ERROR_SECS: u32 = 24 * 60 * 60;

// ActivityPub gateway paths served on the divine.video apex by the
// divine-activity-pub worker (actors, outbox, inbox, nodeinfo). NOTE: WebFinger
// is NOT here — the router serves it directly from the username KV (handle_webfinger).
fn is_activitypub_path(path: &str) -> bool {
    path == "/ap"
        || path.starts_with("/ap/")
        || path == "/.well-known/nodeinfo"
        || path == "/nodeinfo"
        || path.starts_with("/nodeinfo/")
}

fn is_minor_review_case_action_path(path: &str, action: &str) -> bool {
    path.strip_prefix("/v1/minor-review-cases/")
        .and_then(|remainder| remainder.strip_suffix(action))
        .is_some_and(|case_id| !case_id.is_empty() && !case_id.contains('/'))
}

fn api_backend_for(host: &str, method: &str, path: &str) -> &'static str {
    let hostname = host.split(':').next().unwrap_or(host);
    if !hostname.eq_ignore_ascii_case(CANONICAL_API_HOST) {
        return FUNNELCAKE_API_BACKEND;
    }

    let is_greenlight_start_path = path == "/v1/minor-review-cases/greenlight";
    let is_parent_contact_path = is_minor_review_case_action_path(path, "/parent-contact");
    let is_parent_consent_path = is_minor_review_case_action_path(path, "/parent-consent");
    let is_mobile_api_path = path == "/v1/account/moderation-status"
        || is_greenlight_start_path
        || is_parent_contact_path
        || is_parent_consent_path
        || path == "/api/zendesk/pre-auth";
    let is_supported_request = (method == "GET" && path == "/v1/account/moderation-status")
        || (method == "POST"
            && (is_greenlight_start_path || is_parent_contact_path || is_parent_consent_path))
        || (method == "POST" && path == "/api/zendesk/pre-auth")
        || (method == "OPTIONS" && is_mobile_api_path);

    if is_supported_request {
        return MOBILE_API_BACKEND;
    }

    // Reached only for api.divine.video: the canonical-host gate above sends
    // api.dvines.org to Funnelcake whole, so the sound cutover is scoped to one
    // domain without a second host check. Only GET is documented on these paths,
    // and OPTIONS has to reach the proxy so its preflight answer is what a
    // browser sees; every other method stays on Funnelcake.
    if is_sound_proxy_path(path) && matches!(method, "GET" | "OPTIONS") {
        return SOUND_PROXY_BACKEND;
    }

    FUNNELCAKE_API_BACKEND
}

// Subdomains that route to blossom/media server
const BLOSSOM_SUBDOMAINS: &[&str] = &["media", "blossom"];

// Subdomains that route to invite faucet service
const INVITE_SUBDOMAINS: &[&str] = &["invite"];

// Reserved system hosts that must not become usernames, but no longer
// passthrough. Keep these in SYSTEM_SUBDOMAINS so they stay HostType::System.
const RETIRED_SYSTEM_SUBDOMAINS: &[&str] = &["stream"];

// System subdomains that should passthrough to origin
const SYSTEM_SUBDOMAINS: &[&str] = &[
    "www",
    "api",
    "api2",
    "relay2",
    "cdn",
    "admin",
    "support",
    "relay",
    "analytics",
    "blossom",
    "funnel",
    "stream",
    "media",
    "gateway",
    "names",
    "login",
    "pds",
    "feed",
    "labeler",
    "invite",
];

/// Username data stored in KV
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
struct UsernameData {
    pubkey: String,
    #[serde(default)]
    relays: Vec<String>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    atproto_did: Option<String>,
    #[serde(default)]
    atproto_state: Option<String>,
}

/// NIP-05 response format
#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct Nip05Response {
    names: std::collections::HashMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relays: Option<std::collections::HashMap<String, Vec<String>>>,
}

const HTTP3_HOST: &str = "divine.video";
const ALT_SVC_H3: &str = r#"h3=":443"; ma=86400"#;

fn supports_http3(url: &Url) -> bool {
    url.scheme() == "https" && url.host_str() == Some(HTTP3_HOST)
}

/// Advertise the HTTP/3 listener verified for the apex TLS configuration.
/// Unlike Fastly VCL (`h3.alt_svc()`), Fastly Compute does not emit `Alt-Svc`
/// automatically, so browsers otherwise stay on HTTP/2 even on `x.sni` (HTTP/3).
fn http3_alt_svc_header(
    status: StatusCode,
    has_alt_svc: bool,
    supports_http3: bool,
) -> Option<&'static str> {
    if supports_http3 && status != StatusCode::SWITCHING_PROTOCOLS && !has_alt_svc {
        Some(ALT_SVC_H3)
    } else {
        None
    }
}

fn attach_http3_alt_svc(mut resp: Response, supports_http3: bool) -> Response {
    if let Some(value) = http3_alt_svc_header(
        resp.get_status(),
        resp.contains_header("alt-svc"),
        supports_http3,
    ) {
        resp.set_header("alt-svc", value);
    }
    resp
}

#[fastly::main]
fn main(req: Request) -> Result<Response, Error> {
    let supports_http3 = supports_http3(req.get_url());
    let resp = route_request(req)?;
    Ok(attach_http3_alt_svc(resp, supports_http3))
}

fn route_request(req: Request) -> Result<Response, Error> {
    let host = req.get_header_str("host").unwrap_or("").to_string();
    let path = req.get_path().to_string();

    if should_block_scraper_for_host(
        &host,
        req.get_method_str(),
        &path,
        req.get_header_str_lossy(header::USER_AGENT).as_deref(),
    ) {
        return Ok(blocked_scraper_response());
    }

    if is_candidate_host(&host) {
        return passthrough(req, CANDIDATE_API_BACKEND, &host);
    }

    if is_short_link_route(&host, &path) {
        return passthrough(req, SHORTENER_BACKEND, &host);
    }

    // Lightning address lookups (LUD-16) on divine.video apex:
    // forward single-segment /.well-known/lnurlp/<name> reads to divine-name-server.
    if is_lnurlp_route(&host, req.get_method_str(), &path) {
        return passthrough(req, NAME_SERVER_BACKEND, &host);
    }

    // ActivityPub on the divine.video / dvines.org apex:
    //  - /.well-known/webfinger -> served HERE from the username KV (proper 404s).
    //  - /ap/* and /nodeinfo     -> diverted to the divine-activity-pub worker.
    // Everything else (incl. /.well-known/nostr.json + /.well-known/atproto-did) untouched.
    let hostname_only = host.split(':').next().unwrap_or(&host);
    if is_owned_apex_domain(hostname_only) {
        if path == "/.well-known/webfinger" {
            return handle_webfinger(&req);
        }
        if is_activitypub_path(&path) {
            return passthrough(req, ACTIVITYPUB_BACKEND, &host);
        }
    }

    // Parse hostname to determine routing
    match classify_host(&host) {
        HostType::Apex => {
            // Main site - passthrough
            passthrough(req, MAIN_BACKEND, &host)
        }
        HostType::MultiLevel => {
            // Multi-level subdomain (*.admin.dvines.org) - passthrough
            passthrough(req, MAIN_BACKEND, &host)
        }
        HostType::System(subdomain) => {
            // Route to appropriate backend based on subdomain
            let blossom_set: HashSet<&str> = BLOSSOM_SUBDOMAINS.iter().copied().collect();
            let invite_set: HashSet<&str> = INVITE_SUBDOMAINS.iter().copied().collect();
            if is_retired_system_subdomain(&subdomain) {
                Ok(retired_system_response())
            } else if blossom_set.contains(subdomain.as_str()) {
                passthrough(req, BLOSSOM_BACKEND, &host)
            } else if invite_set.contains(subdomain.as_str()) {
                passthrough(req, INVITE_BACKEND, &host)
            } else if subdomain == "api" {
                let backend = api_backend_for(&host, req.get_method_str(), &path);
                passthrough(req, backend, &host)
            } else {
                passthrough(req, MAIN_BACKEND, &host)
            }
        }
        HostType::Username(username) => {
            // Potential username subdomain
            handle_username_request(&username, &path, req)
        }
    }
}

fn is_candidate_host(host: &str) -> bool {
    let hostname = host.split(':').next().unwrap_or(host);
    hostname.eq_ignore_ascii_case("api2.divine.video")
        || hostname.eq_ignore_ascii_case("relay2.divine.video")
}

fn is_short_link_route(host: &str, path: &str) -> bool {
    let hostname = host.split(':').next().unwrap_or(host);
    (hostname.eq_ignore_ascii_case("divine.video")
        || hostname.eq_ignore_ascii_case("www.divine.video"))
        && (path == "/l"
            || path.starts_with("/l/")
            || path == "/api/links"
            || path.starts_with("/api/links/"))
}

fn is_lnurlp_path(path: &str) -> bool {
    let Some(raw_name) = path.strip_prefix("/.well-known/lnurlp/") else {
        return false;
    };
    if raw_name.is_empty() || raw_name.contains('/') {
        return false;
    }
    let decoded = percent_decode_path(raw_name);
    !decoded.is_empty()
        && decoded != "."
        && decoded != ".."
        && !decoded.contains('/')
        && !decoded.contains('\\')
        && !decoded.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_lnurlp_route(host: &str, method: &str, path: &str) -> bool {
    let hostname = host.split(':').next().unwrap_or(host);
    hostname.eq_ignore_ascii_case(CANONICAL_LNURLP_HOST)
        && matches!(method, "GET" | "HEAD")
        && is_lnurlp_path(path)
}

#[derive(Debug, PartialEq)]
enum HostType {
    Apex,
    MultiLevel,
    System(String),
    Username(String),
}

fn classify_host(host: &str) -> HostType {
    // Remove port if present
    let hostname = host.split(':').next().unwrap_or(host);
    let parts: Vec<&str> = hostname.split('.').collect();

    // Check for our domains
    let is_our_domain = parts.len() >= 2 && {
        let tld = parts[parts.len() - 1];
        let sld = parts[parts.len() - 2];
        (sld == "dvines" && tld == "org") || (sld == "divine" && tld == "video")
    };

    if !is_our_domain {
        // Not our domain, passthrough
        return HostType::Apex;
    }

    match parts.len() {
        // dvines.org or divine.video (apex)
        2 => HostType::Apex,
        // x.dvines.org or x.divine.video (single subdomain)
        3 => {
            let subdomain = parts[0].to_lowercase();
            let system_set: HashSet<&str> = SYSTEM_SUBDOMAINS.iter().copied().collect();

            if system_set.contains(subdomain.as_str()) {
                HostType::System(subdomain)
            } else {
                HostType::Username(subdomain)
            }
        }
        // x.y.dvines.org or deeper (multi-level)
        _ => HostType::MultiLevel,
    }
}

fn is_retired_system_subdomain(subdomain: &str) -> bool {
    RETIRED_SYSTEM_SUBDOMAINS
        .iter()
        .any(|retired| subdomain.eq_ignore_ascii_case(retired))
}

fn retired_system_response() -> Response {
    let (status, content_type, body) = retired_system_response_spec();

    Response::from_status(status)
        .with_header(header::CONTENT_TYPE, content_type)
        .with_body(body)
}

fn retired_system_response_spec() -> (StatusCode, &'static str, &'static str) {
    (
        StatusCode::GONE,
        RETIRED_SYSTEM_CONTENT_TYPE,
        RETIRED_SYSTEM_BODY,
    )
}

fn is_owned_apex_domain(hostname: &str) -> bool {
    OWNED_APEX_DOMAINS
        .iter()
        .any(|domain| hostname.eq_ignore_ascii_case(domain))
}

// Backend host headers - must match what the backend expects
const MAIN_BACKEND_HOST: &str = "inherently-ethical-gelding.edgecompute.app";
const BLOSSOM_BACKEND_HOST: &str = "separately-robust-roughy.edgecompute.app";
const INVITE_BACKEND_HOST: &str = "adversely-polished-yak.edgecompute.app";
const FUNNELCAKE_BACKEND_HOST: &str = "relay.divine.video";
const CANDIDATE_BACKEND_HOST: &str = "relay2.divine.video";
const MOBILE_API_BACKEND_HOST: &str = "api-relay-prod.divine.video";
const SOUND_PROXY_BACKEND_HOST: &str = "sounds.divine.video";
const ACTIVITYPUB_BACKEND_HOST: &str = "divine-activity-pub.protestnet.workers.dev";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PassthroughHeaders<'a> {
    backend_host: &'static str,
    original_host: &'a str,
    forwarded_host: &'a str,
    forwarded_proto: &'a str,
}

fn backend_host_for(backend: &str) -> &'static str {
    match backend {
        MAIN_BACKEND => MAIN_BACKEND_HOST,
        BLOSSOM_BACKEND => BLOSSOM_BACKEND_HOST,
        INVITE_BACKEND => INVITE_BACKEND_HOST,
        FUNNELCAKE_API_BACKEND => FUNNELCAKE_BACKEND_HOST,
        CANDIDATE_API_BACKEND => CANDIDATE_BACKEND_HOST,
        MOBILE_API_BACKEND => MOBILE_API_BACKEND_HOST,
        SOUND_PROXY_BACKEND => SOUND_PROXY_BACKEND_HOST,
        ACTIVITYPUB_BACKEND => ACTIVITYPUB_BACKEND_HOST,
        SHORTENER_BACKEND => SHORTENER_BACKEND_HOST,
        NAME_SERVER_BACKEND => NAME_SERVER_BACKEND_HOST,
        _ => MAIN_BACKEND_HOST,
    }
}

// Sound library endpoints implemented by divine-sound-proxy under the
// /api/sounds namespace. The rest of the namespace stays on Funnelcake —
// notably /api/sounds itself, which is a live Funnelcake endpoint AND the
// upstream the proxy's own /api/sounds/trending handler fetches.
const SOUND_PROXY_API_PATHS: &[&str] = &["/api/sounds/providers", "/api/sounds/trending"];

/// Matches `/api/sounds/{sound_event_id}/videos` only, so sibling endpoints
/// such as `/api/sounds/{id}/stats` keep routing to Funnelcake.
fn is_sound_proxy_videos_path(path: &str) -> bool {
    path.strip_prefix("/api/sounds/")
        .and_then(|rest| rest.strip_suffix("/videos"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

fn is_sound_proxy_path(path: &str) -> bool {
    SOUND_PROXY_API_PATHS.contains(&path) || is_sound_proxy_videos_path(path)
}

fn passthrough_headers<'a>(
    backend: &str,
    original_host: &'a str,
    original_proto: &'a str,
) -> PassthroughHeaders<'a> {
    PassthroughHeaders {
        backend_host: backend_host_for(backend),
        original_host,
        forwarded_host: original_host,
        forwarded_proto: original_proto,
    }
}

trait PassthroughHeaderTarget {
    fn header_values(&self, name: HeaderName) -> impl Iterator<Item = &HeaderValue>;
    fn overwrite_header(&mut self, name: &'static str, value: &str);
    fn remove_header_by_name(&mut self, name: &'static str);
}

impl PassthroughHeaderTarget for Request {
    fn header_values(&self, name: HeaderName) -> impl Iterator<Item = &HeaderValue> {
        self.get_header_all(name)
    }

    fn overwrite_header(&mut self, name: &'static str, value: &str) {
        self.set_header(name, value);
    }

    fn remove_header_by_name(&mut self, name: &'static str) {
        self.remove_header(name);
    }
}

impl PassthroughHeaderTarget for Response {
    fn header_values(&self, name: HeaderName) -> impl Iterator<Item = &HeaderValue> {
        self.get_header_all(name)
    }

    fn overwrite_header(&mut self, name: &'static str, value: &str) {
        self.set_header(name, value);
    }

    fn remove_header_by_name(&mut self, name: &'static str) {
        self.remove_header(name);
    }
}

fn response_has_private_cache_control(resp: &impl PassthroughHeaderTarget) -> bool {
    resp.header_values(header::CACHE_CONTROL)
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|directive| {
            let name = directive.split('=').next().unwrap_or("").trim();
            name.eq_ignore_ascii_case("private")
        })
}

fn apply_uncacheable_response_cache_headers(
    resp: &mut impl PassthroughHeaderTarget,
    has_authorization: bool,
) {
    // Match Bunny's pass response policy so edge, CDN, and downstream caches
    // cannot hold stale payment-routing metadata (LNURL-pay discovery or
    // NIP-61 kind-10019 nutzap info) after a wallet removal or handle change.
    let private = has_authorization || response_has_private_cache_control(resp);
    resp.remove_header_by_name("surrogate-control");
    resp.remove_header_by_name("surrogate-key");
    resp.remove_header_by_name("cdn-tag");
    resp.remove_header_by_name("expires");
    resp.overwrite_header("cdn-cache-control", "no-store");
    resp.overwrite_header(
        "cache-control",
        if private {
            "private, no-store"
        } else {
            "no-store"
        },
    );
}

fn apply_passthrough_headers(
    req: &mut impl PassthroughHeaderTarget,
    headers: PassthroughHeaders<'_>,
) {
    req.overwrite_header("host", headers.backend_host);
    req.overwrite_header("x-original-host", headers.original_host);
    req.overwrite_header("x-forwarded-host", headers.forwarded_host);
    req.overwrite_header("x-forwarded-proto", headers.forwarded_proto);
}

trait SharedBackendCacheTarget {
    fn cache_url(&self) -> &Url;
    fn override_cache_key(&mut self, key: [u8; 32]);
}

impl SharedBackendCacheTarget for Request {
    fn cache_url(&self) -> &Url {
        self.get_url()
    }

    fn override_cache_key(&mut self, key: [u8; 32]) {
        self.set_cache_key(key);
    }
}

/// Whether a passthrough send reads Fastly's readthrough cache under the
/// rewritten backend `Host` and so needs a per-public-host key. Pass requests
/// skip the cache, and strict TV sets its own host-scoped key.
fn needs_shared_backend_cache_key(cache_mode: PassthroughCacheMode, strict_tv: bool) -> bool {
    !strict_tv && matches!(cache_mode, PassthroughCacheMode::Cacheable { .. })
}

/// Rewrites a passthrough request for its backend. The cache key is set in the
/// same step as the `Host` rewrite so a cacheable send cannot use the shared
/// backend `Host` as its key.
fn forward_to_shared_backend(
    req: &mut (impl PassthroughHeaderTarget + SharedBackendCacheTarget),
    headers: PassthroughHeaders<'_>,
    backend: &str,
    isolate_cache: bool,
    encoding_policy: Option<AcceptEncodingPolicy>,
) {
    if isolate_cache {
        let key = shared_backend_cache_key(headers.original_host, backend, req.cache_url());
        req.override_cache_key(key);
    }
    apply_passthrough_request_headers(req, backend, headers, encoding_policy);
}

fn is_websocket_upgrade(req: &impl PassthroughHeaderTarget) -> bool {
    req.header_values(header::UPGRADE)
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|protocol| protocol.trim().eq_ignore_ascii_case("websocket"))
}

fn apply_client_class_header(req: &mut impl PassthroughHeaderTarget) {
    let user_agent = req
        .header_values(header::USER_AGENT)
        .next()
        .map(|value| String::from_utf8_lossy(value.as_bytes()));
    let client_class = classify_client_class(user_agent.as_deref());
    req.overwrite_header(CLIENT_CLASS_HEADER, client_class.as_str());
}

fn apply_normalized_accept_encoding(
    req: &mut impl PassthroughHeaderTarget,
    policy: AcceptEncodingPolicy,
) {
    let normalized = {
        let values: Vec<_> = req
            .header_values(header::ACCEPT_ENCODING)
            .map(|value| String::from_utf8_lossy(value.as_bytes()))
            .collect();
        policy.normalize(&values.join(","))
    };
    match normalized {
        Some(encoding) => req.overwrite_header("accept-encoding", encoding),
        None => req.remove_header_by_name("accept-encoding"),
    }
}

fn apply_passthrough_request_headers(
    req: &mut impl PassthroughHeaderTarget,
    backend: &str,
    headers: PassthroughHeaders<'_>,
    encoding_policy: Option<AcceptEncodingPolicy>,
) {
    if let Some(policy) = encoding_policy {
        apply_normalized_accept_encoding(req, policy);
    }
    if backend == MAIN_BACKEND {
        apply_client_class_header(req);
    }
    apply_passthrough_headers(req, headers);
}

/// Rewrites an active username request for divine-web, keyed by its public host.
fn forward_profile_to_main_backend(
    req: &mut (impl PassthroughHeaderTarget + SharedBackendCacheTarget),
    original_host: &str,
    scheme: &str,
    encoding_policy: Option<AcceptEncodingPolicy>,
) {
    let key = shared_backend_cache_key(original_host, MAIN_BACKEND, req.cache_url());
    req.override_cache_key(key);
    apply_profile_request_headers(req, original_host, scheme, encoding_policy);
}

fn web_cache_vary<'a>(vary: impl Iterator<Item = &'a str>) -> Option<Vec<HeaderName>> {
    let mut headers = vary
        .map(str::parse::<HeaderName>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if headers.contains(&HeaderName::from_static(CLIENT_CLASS_HEADER))
        && headers.contains(&header::USER_AGENT)
        && !headers.iter().any(|name| name.as_str() == "*")
    {
        headers.retain(|name| name != header::USER_AGENT);
        return Some(headers);
    }
    None
}

fn use_client_class_cache_variants(
    candidate: &mut CandidateResponse,
) -> Result<(), SendErrorCause> {
    // The web origin opts in by varying on the router-stamped class. Change
    // only Fastly's cache rule so user agents still distinguish downstream copies.
    if let Some(vary) = web_cache_vary(candidate.get_vary()) {
        candidate.set_vary(&vary);
    }
    Ok(())
}

fn configure_web_cache_variants(req: &mut Request) {
    // Viceroy passes requests to the origin without an HTTP cache and rejects
    // after-send hooks. Keep local routing usable with ordinary passthrough.
    if std::env::var("FASTLY_HOSTNAME").as_deref() != Ok("localhost") {
        req.set_after_send(use_client_class_cache_variants);
    }
}

fn apply_profile_request_headers(
    req: &mut impl PassthroughHeaderTarget,
    original_host: &str,
    scheme: &str,
    encoding_policy: Option<AcceptEncodingPolicy>,
) {
    let headers = passthrough_headers(MAIN_BACKEND, original_host, scheme);
    apply_passthrough_request_headers(req, MAIN_BACKEND, headers, encoding_policy);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ApiCachePolicy {
    cacheable: bool,
    fallback_ttl_secs: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PassthroughCacheMode {
    Pass,
    Cacheable {
        fallback_ttl_secs: Option<u32>,
        honors_origin_stale_if_error: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateCacheAction {
    ServeStale,
    SetFallbackTtl(Duration),
    PreserveOrigin,
}

fn stale_if_error_override_secs(cache_mode: PassthroughCacheMode) -> Option<u32> {
    match cache_mode {
        PassthroughCacheMode::Pass => None,
        PassthroughCacheMode::Cacheable {
            honors_origin_stale_if_error,
            ..
        } => Some(if honors_origin_stale_if_error {
            EDGE_STALE_IF_ERROR_SECS
        } else {
            0
        }),
    }
}

fn is_public_divine_host(host: &str) -> bool {
    let hostname = host.split(':').next().unwrap_or(host);

    is_owned_apex_domain(hostname) || matches!(classify_host(host), HostType::System(_))
}

fn should_bypass_cache(host: &str, path: &str) -> bool {
    is_public_divine_host(host) && (path.starts_with("/.well-known/") || is_activitypub_path(path))
}

fn is_user_nutzap_info_path(path: &str) -> bool {
    let Some(user_path) = path.strip_prefix("/api/users/") else {
        return false;
    };
    let mut segments = user_path.split('/');
    matches!(
        (segments.next(), segments.next(), segments.next(), segments.next()),
        (Some(pubkey), Some("events"), Some(kind), None)
            if !pubkey.is_empty() && percent_decode_path(kind).parse::<u16>() == Ok(10019)
    )
}

fn is_uncacheable_payment_api_route(host: &str, path: &str) -> bool {
    (is_candidate_host(host)
        || matches!(classify_host(host), HostType::System(ref subdomain) if subdomain == "api"))
        && is_user_nutzap_info_path(path)
}

fn api_cache_policy(
    host: &str,
    method: &str,
    path: &str,
    has_authorization: bool,
    is_websocket_upgrade: bool,
) -> ApiCachePolicy {
    let is_api_host =
        matches!(classify_host(host), HostType::System(ref subdomain) if subdomain == "api");
    let is_cacheable_api_path = path.starts_with("/api/")
        && !path.starts_with("/api/docs")
        && !is_user_nutzap_info_path(path);

    if !is_api_host
        || !is_cacheable_api_path
        || !method.eq_ignore_ascii_case("GET")
        || has_authorization
        || is_websocket_upgrade
    {
        return ApiCachePolicy {
            cacheable: false,
            fallback_ttl_secs: None,
        };
    }

    ApiCachePolicy {
        cacheable: true,
        fallback_ttl_secs: Some(30),
    }
}

fn is_rss_feed_path(path: &str) -> bool {
    path.starts_with("/feed/")
}

fn honors_origin_stale_if_error(
    host: &str,
    method: &str,
    path: &str,
    has_authorization: bool,
    is_websocket_upgrade: bool,
    policy: ApiCachePolicy,
) -> bool {
    let is_api_host =
        matches!(classify_host(host), HostType::System(ref subdomain) if subdomain == "api");

    is_api_host
        && method.eq_ignore_ascii_case("GET")
        && !has_authorization
        && !is_websocket_upgrade
        // The origin enforces an hourly batch expiry for this paginated feed.
        && path != "/api/videos/recent-restorations"
        && (policy.cacheable || is_rss_feed_path(path))
}

fn candidate_cache_action(
    honors_origin_stale_if_error: bool,
    is_server_error: bool,
    stale_if_error_available: bool,
    has_surrogate_control: bool,
    response_ttl: Duration,
    fallback_ttl_secs: Option<u32>,
) -> CandidateCacheAction {
    if is_server_error {
        return if honors_origin_stale_if_error && stale_if_error_available {
            CandidateCacheAction::ServeStale
        } else {
            CandidateCacheAction::PreserveOrigin
        };
    }

    if !has_surrogate_control
        && response_ttl.is_zero()
        && let Some(ttl_secs) = fallback_ttl_secs
    {
        return CandidateCacheAction::SetFallbackTtl(Duration::from_secs(ttl_secs as u64));
    }

    CandidateCacheAction::PreserveOrigin
}

fn should_register_cache_hook(
    fallback_ttl_secs: Option<u32>,
    honors_origin_stale_if_error: bool,
) -> bool {
    fallback_ttl_secs.is_some() || honors_origin_stale_if_error
}

fn passthrough_cache_mode(
    host: &str,
    method: &str,
    path: &str,
    has_authorization: bool,
    is_websocket_upgrade: bool,
    backend: &str,
) -> PassthroughCacheMode {
    if is_candidate_host(host) || should_bypass_cache(host, path) || is_websocket_upgrade {
        return PassthroughCacheMode::Pass;
    }

    let is_api_host =
        matches!(classify_host(host), HostType::System(ref subdomain) if subdomain == "api");
    if matches!(
        backend,
        MOBILE_API_BACKEND | SOUND_PROXY_BACKEND | SHORTENER_BACKEND | NAME_SERVER_BACKEND
    ) {
        return PassthroughCacheMode::Pass;
    }

    let policy = api_cache_policy(host, method, path, has_authorization, is_websocket_upgrade);
    let honors_origin_stale_if_error = honors_origin_stale_if_error(
        host,
        method,
        path,
        has_authorization,
        is_websocket_upgrade,
        policy,
    );
    let is_api_rss_path = is_rss_feed_path(path) && is_api_host;

    if (path.starts_with("/api/") && !policy.cacheable)
        || (is_api_rss_path && !honors_origin_stale_if_error)
    {
        return PassthroughCacheMode::Pass;
    }

    PassthroughCacheMode::Cacheable {
        fallback_ttl_secs: policy.fallback_ttl_secs,
        honors_origin_stale_if_error,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptEncodingPolicy {
    /// Collapse to a single best coding (`br` > `gzip` > absent) for origins
    /// that support both brotli and gzip on every cacheable endpoint.
    PreferSingle,
    /// Keep the offered `br` and `gzip` codings in canonical form while
    /// preserving their relative preference. Static assets can use either
    /// coding, and edge-templated HTML can use gzip.
    PreserveBrAndGzip,
}

impl AcceptEncodingPolicy {
    fn normalize(self, header: &str) -> Option<&'static str> {
        match self {
            AcceptEncodingPolicy::PreferSingle => normalized_accept_encoding(header),
            AcceptEncodingPolicy::PreserveBrAndGzip => normalized_main_accept_encoding(header),
        }
    }
}

/// Only normalize where the origin currently varies on `Accept-Encoding`.
/// A `pass` request is never stored, so rewriting its `Accept-Encoding` would
/// change what the client receives while collapsing nothing.
fn accept_encoding_policy(
    cache_mode: PassthroughCacheMode,
    backend: &str,
    host: &str,
    method: &str,
    path: &str,
) -> Option<AcceptEncodingPolicy> {
    if !matches!(cache_mode, PassthroughCacheMode::Cacheable { .. }) {
        return None;
    }
    if backend == FUNNELCAKE_API_BACKEND
        && matches!(classify_host(host), HostType::System(ref subdomain) if subdomain == "api")
        && path.starts_with("/api/")
    {
        return Some(AcceptEncodingPolicy::PreferSingle);
    }
    if backend == MAIN_BACKEND
        && (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
    {
        return Some(AcceptEncodingPolicy::PreserveBrAndGzip);
    }
    None
}

fn profile_accept_encoding_policy(
    method: &str,
    is_websocket_upgrade: bool,
) -> Option<AcceptEncodingPolicy> {
    (!is_websocket_upgrade
        && (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")))
    .then_some(AcceptEncodingPolicy::PreserveBrAndGzip)
}

/// Fastly keys a cached object on the request header, and the API and web
/// origins send `Vary: Accept-Encoding`, so without this every distinct header
/// *string* becomes its own object for byte-identical content. Measured against
/// production on 2026-08-17, one warmed URL: `gzip` HIT, then
/// `gzip, deflate` MISS, `gzip, deflate, br` MISS, `br, gzip` MISS,
/// `gzip, deflate, br, zstd` MISS, `identity` MISS. Clients differ freely
/// here — Chrome sends `gzip, deflate, br, zstd`, Dart's http package sends
/// `gzip` — so one URL fragments across many objects, each filled from the
/// origin independently.
///
/// Brotli is preferred where offered: a 50-video category page measures
/// 1,820,406 bytes identity, 257,497 gzip, 116,821 brotli.
///
/// Quality values are parsed rather than substring-matched. `br;q=0` is an
/// explicit refusal, and treating it as an offer would serve brotli to a
/// client that asked us not to.
fn parse_accepted_encodings(header: &str) -> (f32, f32) {
    let mut wildcard = 0.0;
    let mut brotli: Option<f32> = None;
    let mut gzip: Option<f32> = None;

    for token in header.split(',') {
        let mut parts = token.split(';');
        let coding = parts.next().unwrap_or("").trim();
        let quality = parts
            .filter_map(|param| {
                let (name, value) = param.split_once('=')?;
                if !name.trim().eq_ignore_ascii_case("q") {
                    return None;
                }
                value.trim().parse::<f32>().ok().filter(|q| q.is_finite())
            })
            .reduce(f32::min)
            .unwrap_or(1.0)
            .clamp(0.0, 1.0);

        if coding.eq_ignore_ascii_case("br") {
            brotli = Some(brotli.unwrap_or(0.0).max(quality));
        } else if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            gzip = Some(gzip.unwrap_or(0.0).max(quality));
        } else if coding == "*" {
            wildcard = quality;
        }
    }

    (brotli.unwrap_or(wildcard), gzip.unwrap_or(wildcard))
}

fn normalized_accept_encoding(header: &str) -> Option<&'static str> {
    let (brotli, gzip) = parse_accepted_encodings(header);
    if brotli > 0.0 {
        Some("br")
    } else if gzip > 0.0 {
        Some("gzip")
    } else {
        None
    }
}

fn normalized_main_accept_encoding(header: &str) -> Option<&'static str> {
    let (brotli, gzip) = parse_accepted_encodings(header);
    match (brotli > 0.0, gzip > 0.0) {
        (true, true) if brotli > gzip => Some("br, gzip;q=0.5"),
        (true, true) if gzip > brotli => Some("gzip, br;q=0.5"),
        (true, true) => Some("br, gzip"),
        (true, false) => Some("br"),
        (false, true) => Some("gzip"),
        (false, false) => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum TvRequest {
    Strict,
    UnsupportedView,
}

fn percent_decode_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    // Preserve route classification when an opaque segment is not valid UTF-8.
    String::from_utf8_lossy(&out).into_owned()
}

fn normalized_api_path_segments(path: &str) -> Vec<String> {
    let decoded = percent_decode_path(path);
    let mut segments = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment.to_string()),
        }
    }
    segments
}

fn raw_split_api_path_segments(path: &str) -> Vec<String> {
    let mut segments = Vec::new();
    for raw_segment in path.split('/') {
        let segment = percent_decode_path(raw_segment);
        match segment.as_str() {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    segments
}

fn match_strict_tv_supports_view(segments: &[String]) -> Option<bool> {
    let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["api", "search"]
        | ["api", "v2", "search"]
        | ["api", "featured-tabs"]
        | ["api", "v2", "lists"]
        | ["api", "videos", _, "comments"]
        | ["api", "v2", "videos", _, "comments"] => Some(false),
        ["api", "videos"]
        | ["api", "v2", "videos"]
        | ["api", "lists", _, _, "items"]
        | ["api", "v2", "lists", _, _, "items"]
        | ["api", "users", _, "feed" | "recommendations"]
        | ["api", "featured-tabs", _, "videos"] => Some(true),
        _ => None,
    }
}

fn is_user_recommendations_segments(segments: &[String]) -> bool {
    let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
    matches!(refs.as_slice(), ["api", "users", _, "recommendations"])
}

fn tv_request(path: &str, url: &Url) -> Option<TvRequest> {
    // Check both full-decoded segments (catches `/api/v2%2Fvideos`) and
    // raw-slash-split per-segment-decoded segments (catches `%2F` inside a
    // list d-tag such as `/api/v2/lists/<pubkey>/my%2Flist/items`).
    let full = normalized_api_path_segments(path);
    let raw = raw_split_api_path_segments(path);
    let supports_tv_view =
        match_strict_tv_supports_view(&full).or_else(|| match_strict_tv_supports_view(&raw))?;
    let mut view = false;
    for (key, value) in url.query_pairs() {
        match (key.as_ref(), value.as_ref()) {
            ("moderation_profile", "strict") => return Some(TvRequest::Strict),
            ("view", "tv") => view = true,
            _ => {}
        }
    }
    view.then_some(if supports_tv_view {
        TvRequest::Strict
    } else {
        TvRequest::UnsupportedView
    })
}

fn strict_tv_uses_caller_context(path: &str, url: &Url, has_pubkey: bool) -> bool {
    if has_pubkey {
        return true;
    }

    // Funnelcake does not share recommendations with request-specific ranking
    // inputs. Pass these before lookup so private responses do not serialize
    // waiters behind repeated uncacheable fills.
    (is_user_recommendations_segments(&normalized_api_path_segments(path))
        || is_user_recommendations_segments(&raw_split_api_path_segments(path)))
        && has_ranking_inputs(url)
}

fn has_ranking_inputs(url: &Url) -> bool {
    url.query_pairs().any(|(name, _)| {
        matches!(
            name.as_ref(),
            "followed_hashtags" | "preferred_languages" | "seed"
        )
    })
}

/// Use the same URL for cache lookup and the origin so a shared response
/// cannot reflect another visitor's tracking fields. Keep all other fields
/// byte-for-byte, including repeated keys, bare flags and opaque cursors.
fn strip_cache_tracking(url: &mut Url, host: &str, backend: &str) {
    const TRACKING: &[&str] = &[
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "fbclid",
        "gclid",
    ];
    let Some(query) = url.query() else { return };
    let hostname = host.split(':').next().unwrap_or(host);
    // The www and account-portability redirects preserve the incoming query.
    let web = backend == MAIN_BACKEND
        && is_owned_apex_domain(hostname)
        && !matches!(url.path(), "/account-portability" | "/account-portability/");
    let api = backend == FUNNELCAKE_API_BACKEND && url.path().starts_with("/api/");
    if !web && !api {
        return;
    }

    let is_tracking = |field: &str| {
        let name = field.split_once('=').map_or(field, |(name, _)| name);
        let decoded = name.contains('%').then(|| percent_decode_path(name));
        let name = decoded.as_deref().unwrap_or(name);
        TRACKING.iter().any(|key| name.eq_ignore_ascii_case(key))
    };
    if query.split('&').any(is_tracking) {
        // Only anonymous strict user recommendations use public ranking.
        // Other recommendation routes can be personalized or session-specific.
        if api {
            let segments = normalized_api_path_segments(url.path());
            if segments
                .iter()
                .any(|s| s == "recommendations" || s.ends_with("-recommendations"))
                && (!is_user_recommendations_segments(&segments)
                    || tv_request(url.path(), url) != Some(TvRequest::Strict)
                    || has_ranking_inputs(url))
            {
                return;
            }
        }
        let clean = query
            .split('&')
            .filter(|field| !is_tracking(field))
            .collect::<Vec<_>>()
            .join("&");
        url.set_query((!clean.is_empty()).then_some(&clean));
    }
}

fn strict_tv_cache_key(public_host: &str, url: &Url) -> [u8; 32] {
    let mut hash = Sha256::new();
    // Start a new cache namespace so requests cannot reuse entries filled
    // before the origin attestation and stale controls were introduced.
    hash.update(b"divine-router:strict-tv:v1\0");
    hash.update(public_host.to_ascii_lowercase().as_bytes());
    hash.update(b"\0");
    hash.update(url.as_str().as_bytes());
    hash.finalize().into()
}

/// Lowercases the public host and drops any port and trailing dot, so
/// `Divine.Video:443` and `divine.video.` share one cache namespace.
fn normalized_public_host(host: &str) -> String {
    let hostname = host.rsplit_once(':').map_or(host, |(name, port)| {
        if port.bytes().all(|byte| byte.is_ascii_digit()) {
            name
        } else {
            host
        }
    });
    hostname.trim_end_matches('.').to_ascii_lowercase()
}

/// Cache key for requests whose `Host` is rewritten to a shared backend host.
///
/// Fastly's default key is the `Host` header plus the URL path, so after the
/// rewrite every public host forwarded to one backend would share entries.
/// `divine.video/` could then serve a `404` filled by an `alice.divine.video/`
/// request. Keying on the public host keeps each host in its own namespace.
/// Single-URL purges do not compute this key, so invalidate these entries with
/// surrogate-key purges or purge-all.
fn shared_backend_cache_key(public_host: &str, backend: &str, url: &Url) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"divine-router:shared-backend:v1\0");
    hash.update(normalized_public_host(public_host).as_bytes());
    hash.update(b"\0");
    hash.update(backend.as_bytes());
    hash.update(b"\0");
    hash.update(url.scheme().as_bytes());
    hash.update(b"\0");
    hash.update(url.path().as_bytes());
    hash.update(b"\0");
    hash.update(url.query().unwrap_or("").as_bytes());
    hash.finalize().into()
}

fn strict_tv_response_allowed(status: StatusCode, policy: Option<&str>) -> bool {
    status.is_client_error()
        || status.is_server_error()
        || (status.is_success() && policy == Some(STRICT_TV_POLICY))
}

fn strict_tv_cache_lease(status: StatusCode, surrogate_control: Option<&str>) -> Option<Duration> {
    if !status.is_success() {
        return None;
    }

    let mut min_max_age: Option<u64> = None;
    for raw_directive in surrogate_control?.split(',') {
        let directive = raw_directive.trim();
        if directive.is_empty() {
            continue;
        }
        let (name, value) = match directive.split_once('=') {
            Some((name, value)) => (name.trim(), Some(value.trim())),
            None => (directive, None),
        };
        if name.eq_ignore_ascii_case("no-store")
            || name.eq_ignore_ascii_case("private")
            || name.eq_ignore_ascii_case("no-cache")
        {
            return None;
        }
        if name.eq_ignore_ascii_case("max-age") {
            if let Some(secs) = value.and_then(|v| v.parse::<u64>().ok()) {
                min_max_age = Some(min_max_age.map_or(secs, |cur| cur.min(secs)));
            }
        }
    }
    let max_age = min_max_age?;
    (max_age > 0).then(|| Duration::from_secs(max_age).min(STRICT_TV_MAX_AGE))
}

fn strict_tv_lease_expired(lease: Option<Duration>, age: Duration) -> bool {
    lease.is_some_and(|lease| age >= lease)
}

fn strict_tv_unleased_success_age_rejected(
    status: StatusCode,
    lease: Option<Duration>,
    age: Duration,
    all_ages_zero_or_absent: bool,
) -> bool {
    status.is_success() && lease.is_none() && (age > Duration::ZERO || !all_ages_zero_or_absent)
}

fn strict_tv_pass_age_allowed(age: &fastly::http::HeaderValue) -> bool {
    // Age is a single delta-seconds value. Absent or zero is the only age
    // allowed on caller-private reads; surrogate headers may be stripped.
    let digits = age.as_bytes();
    !digits.is_empty() && digits.iter().all(|&byte| byte == b'0')
}

fn configure_strict_tv_cache(req: &mut Request, public_host: &str) {
    let key = strict_tv_cache_key(public_host, req.get_url());
    req.set_cache_key(key);
    req.set_stale_if_error(0);
    req.set_stale_while_revalidate(0);
    req.set_after_send(|candidate| {
        let status = candidate.get_status();
        if !strict_tv_response_allowed(status, candidate.get_header_str(STRICT_TV_POLICY_HEADER)) {
            return Err(SendErrorCause::Custom(Error::msg(
                "strict TV origin policy or status rejected",
            )));
        }

        let lease = strict_tv_cache_lease(status, candidate.get_header_str("surrogate-control"));
        let age = candidate.get_age();
        let all_ages_zero_or_absent = candidate
            .get_header_all(header::AGE)
            .all(strict_tv_pass_age_allowed);
        if strict_tv_lease_expired(lease, age)
            || strict_tv_unleased_success_age_rejected(status, lease, age, all_ages_zero_or_absent)
        {
            return Err(SendErrorCause::Custom(Error::msg(
                "strict TV lease expired",
            )));
        }
        candidate.set_stale_if_error(Duration::ZERO);
        candidate.set_stale_while_revalidate(Duration::ZERO);
        let remaining = lease
            .unwrap_or_default()
            .saturating_sub(age)
            .min(candidate.get_ttl());
        // Check the SDK's effective storage keys, not the raw response header.
        let has_purge_key = candidate
            .get_surrogate_keys()
            .any(|key| key == STRICT_TV_SURROGATE_KEY);
        if remaining.is_zero() || !has_purge_key {
            candidate.set_uncacheable(false);
        } else {
            candidate.set_ttl(remaining);
        }
        Ok(())
    });
}

fn strict_tv_error(status: StatusCode, body: &'static str) -> Response {
    Response::from_status(status)
        .with_header(header::CONTENT_TYPE, "application/json")
        .with_header(header::CACHE_CONTROL, "private, no-store")
        .with_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .with_body(body)
}

fn strict_tv_unavailable() -> Response {
    strict_tv_error(
        StatusCode::SERVICE_UNAVAILABLE,
        r#"{"error":"Strict content check unavailable"}"#,
    )
}

#[allow(clippy::too_many_arguments)]
fn strict_tv_cache_mode(
    original_host: &str,
    method: &str,
    path: &str,
    url: &Url,
    has_authorization: bool,
    has_pubkey: bool,
    is_websocket_upgrade: bool,
    backend: &str,
) -> PassthroughCacheMode {
    // Force Pass directly for authenticated/caller-private strict TV reads so
    // non-canonical prefixes like `//api/...` or `/%61pi/...` cannot bypass
    // `passthrough_cache_mode`'s raw `/api/` prefix check and enter shared cache.
    if has_authorization
        || is_websocket_upgrade
        || strict_tv_uses_caller_context(path, url, has_pubkey)
    {
        return PassthroughCacheMode::Pass;
    }

    passthrough_cache_mode(
        original_host,
        method,
        path,
        false,
        is_websocket_upgrade,
        backend,
    )
}

fn passthrough(req: Request, backend: &str, original_host: &str) -> Result<Response, Error> {
    let mut req = req;
    let path = req.get_path().to_string();
    let request_scheme: &'static str = match req.get_url().scheme() {
        "http" => "http",
        _ => "https",
    };
    let headers = passthrough_headers(backend, original_host, request_scheme);
    let has_authorization = req.contains_header(header::AUTHORIZATION);
    let is_websocket_upgrade = is_websocket_upgrade(&req);
    let tv_request = if backend == FUNNELCAKE_API_BACKEND
        && matches!(classify_host(original_host), HostType::System(ref subdomain) if subdomain == "api")
        && req.get_method_str().eq_ignore_ascii_case("GET")
    {
        tv_request(&path, req.get_url())
    } else {
        None
    };
    if tv_request == Some(TvRequest::UnsupportedView) {
        return Ok(strict_tv_error(
            StatusCode::BAD_REQUEST,
            r#"{"error":"Use moderation_profile=strict on this endpoint"}"#,
        ));
    }
    let strict_tv = tv_request == Some(TvRequest::Strict);

    let cache_mode = if strict_tv {
        strict_tv_cache_mode(
            original_host,
            req.get_method_str(),
            &path,
            req.get_url(),
            has_authorization,
            req.contains_header("x-pubkey"),
            is_websocket_upgrade,
            backend,
        )
    } else {
        passthrough_cache_mode(
            original_host,
            req.get_method_str(),
            &path,
            has_authorization,
            is_websocket_upgrade,
            backend,
        )
    };

    if matches!(cache_mode, PassthroughCacheMode::Cacheable { .. })
        && req.get_method_str() == "GET"
        && !has_authorization
        && !req.contains_header("x-pubkey")
        && req.get_url().query().is_some()
    {
        strip_cache_tracking(&mut req.get_url_mut(), original_host, backend);
    }

    if strict_tv {
        req.remove_header(STRICT_TV_POLICY_HEADER);
        if cache_mode == PassthroughCacheMode::Pass {
            req.set_pass(true);
        } else {
            configure_strict_tv_cache(&mut req, original_host);
        }
    } else {
        // Pin eligible API/RSS stale reuse at the edge. Ordinary cacheable routes retain the
        // zero-second opt-out, while pass routes receive no override that could reverse pass mode.
        if let Some(stale_if_error_secs) = stale_if_error_override_secs(cache_mode) {
            req.set_stale_if_error(stale_if_error_secs);
        }

        match cache_mode {
            PassthroughCacheMode::Pass => req.set_pass(true),
            PassthroughCacheMode::Cacheable {
                fallback_ttl_secs,
                honors_origin_stale_if_error,
            } => {
                if backend == MAIN_BACKEND {
                    configure_web_cache_variants(&mut req);
                } else if should_register_cache_hook(
                    fallback_ttl_secs,
                    honors_origin_stale_if_error,
                ) {
                    req.set_after_send(move |candidate| {
                        match candidate_cache_action(
                            honors_origin_stale_if_error,
                            candidate.get_status().is_server_error(),
                            candidate.stale_if_error_available(),
                            candidate.contains_header("surrogate-control"),
                            candidate.get_ttl(),
                            fallback_ttl_secs,
                        ) {
                            CandidateCacheAction::ServeStale => {
                                // An after-send error discards the 5xx candidate and serves available stale.
                                Err(SendErrorCause::DestinationUnavailable)
                            }
                            CandidateCacheAction::SetFallbackTtl(ttl) => {
                                candidate.set_ttl(ttl);
                                Ok(())
                            }
                            CandidateCacheAction::PreserveOrigin => Ok(()),
                        }
                    });
                }
            }
        }
    }

    let encoding_policy = accept_encoding_policy(
        cache_mode,
        backend,
        original_host,
        req.get_method_str(),
        &path,
    );
    forward_to_shared_backend(
        &mut req,
        headers,
        backend,
        needs_shared_backend_cache_key(cache_mode, strict_tv),
        encoding_policy,
    );
    let mut response = match req.send(backend) {
        Ok(response) => response,
        Err(error) if strict_tv => {
            eprintln!(
                "strict TV upstream response unavailable: {}",
                error.root_cause()
            );
            return Ok(strict_tv_unavailable());
        }
        Err(error) => return Err(error.into()),
    };
    if strict_tv {
        // A backend pass skips cache hooks, and a hit skips the origin entirely.
        if !strict_tv_response_allowed(
            response.get_status(),
            response.get_header_str(STRICT_TV_POLICY_HEADER),
        ) {
            eprintln!(
                "strict TV policy or status rejected: {}",
                response.get_status()
            );
            return Ok(strict_tv_unavailable());
        }
        if cache_mode == PassthroughCacheMode::Pass
            && response.get_status().is_success()
            && !response
                .get_header_all(header::AGE)
                .all(strict_tv_pass_age_allowed)
        {
            eprintln!("strict TV pass rejected a nonzero or invalid Age");
            return Ok(strict_tv_unavailable());
        }
        // This runs after the readthrough cache decision. TV clients should
        // always return to the edge so moderation purges reach each new read.
        response.remove_header("surrogate-control");
        response.remove_header("surrogate-key");
        response.set_header(header::CACHE_CONTROL, "private, no-store");
    } else if backend == NAME_SERVER_BACKEND
        || is_uncacheable_payment_api_route(original_host, &path)
    {
        apply_uncacheable_response_cache_headers(&mut response, has_authorization);
    }
    Ok(response)
}

fn handle_username_request(username: &str, path: &str, req: Request) -> Result<Response, Error> {
    // Check if this is an ATProto DID resolution request
    if path == "/.well-known/atproto-did" {
        return handle_atproto_did(username);
    }

    // Check if this is a NIP-05 request
    if path == "/.well-known/nostr.json" {
        return handle_nip05(username, &req);
    }

    // Look up username in KV store
    let user_data = lookup_username(username);

    match user_data {
        Some(data) if data.status == "active" => {
            // Valid username - forward to divine-web backend
            serve_profile(username, &data, req)
        }
        _ => {
            // Username not found or not active - return 404
            Ok(Response::from_status(StatusCode::NOT_FOUND)
                .with_header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .with_body(format!(
                    r#"<!DOCTYPE html>
<html>
<head><title>Not Found</title></head>
<body>
<h1>@{} not found</h1>
<p>This username is not registered on Divine.</p>
<p><a href="https://divine.video">Go to Divine</a></p>
</body>
</html>"#,
                    username
                )))
        }
    }
}

// WebFinger (RFC 7033) for @user@divine.video, served from the username KV.
// Returns a JRD whose rel:self points at the AP gateway actor; 404 for unknown
// or non-active users. No origin subrequest — reads the same KV as NIP-05.
fn handle_webfinger(req: &Request) -> Result<Response, Error> {
    let resource = req
        .get_url()
        .query_pairs()
        .find(|(k, _)| k == "resource")
        .map(|(_, v)| v.to_string())
        .unwrap_or_default();

    let user = match parse_webfinger_resource(&resource) {
        WebFingerLookup::Lookup(user) => user,
        WebFingerLookup::BadRequest => {
            return Ok(Response::from_status(StatusCode::BAD_REQUEST)
                .with_header(header::CONTENT_TYPE, "application/json")
                .with_body("{\"error\":\"missing or malformed resource\"}"));
        }
        WebFingerLookup::NotFound => {
            return Ok(webfinger_not_found_response());
        }
    };

    match lookup_username(&user) {
        Some(data) if data.status == "active" => {
            let jrd = build_webfinger_jrd(&user);
            Ok(Response::from_status(StatusCode::OK)
                .with_header(header::CONTENT_TYPE, "application/jrd+json")
                .with_header("Access-Control-Allow-Origin", "*")
                .with_body(serde_json::to_string(&jrd).unwrap_or_default()))
        }
        _ => Ok(webfinger_not_found_response()),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum WebFingerLookup {
    Lookup(String),
    BadRequest,
    NotFound,
}

fn parse_webfinger_resource(resource: &str) -> WebFingerLookup {
    let acct = resource.strip_prefix("acct:").unwrap_or(resource);
    let mut parts = acct.splitn(2, '@');
    let user = parts.next().unwrap_or("").to_lowercase();

    if user.is_empty() {
        return WebFingerLookup::BadRequest;
    }

    // Any owned apex is accepted here regardless of which apex served the
    // request (e.g. acct:x@dvines.org is honored on the divine.video host and
    // vice versa). This is deliberate: the subject is canonicalized to
    // divine.video and the user is still verified against KV.
    if let Some(host) = parts.next() {
        if !is_owned_apex_domain(host) {
            return WebFingerLookup::NotFound;
        }
    }

    WebFingerLookup::Lookup(user)
}

fn build_webfinger_jrd(user: &str) -> serde_json::Value {
    let actor = format!("https://{}/ap/users/{}", CANONICAL_WEBFINGER_DOMAIN, user);
    let profile = format!("https://{}.{}", user, CANONICAL_WEBFINGER_DOMAIN);

    // dvines.org is an owned apex, but ActivityPub actor/profile URLs are
    // canonical on divine.video. Keep the WebFinger subject aligned with them.
    serde_json::json!({
        "subject": format!("acct:{}@{}", user, CANONICAL_WEBFINGER_DOMAIN),
        "aliases": [profile, actor],
        "links": [
            {"rel": "http://webfinger.net/rel/profile-page", "type": "text/html", "href": profile},
            {"rel": "self", "type": "application/activity+json", "href": actor}
        ]
    })
}

fn webfinger_not_found_response() -> Response {
    Response::from_status(StatusCode::NOT_FOUND)
        .with_header(header::CONTENT_TYPE, "application/json")
        .with_header("Access-Control-Allow-Origin", "*")
        .with_body("{\"error\":\"not found\"}")
}

fn handle_nip05(username: &str, req: &Request) -> Result<Response, Error> {
    // Get the queried name from ?name= parameter, default to username
    let url = req.get_url();
    let queried_name = url
        .query_pairs()
        .find(|(k, _)| k == "name")
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| username.to_string());

    // Always look up the subdomain username in KV, not the queried name
    let user_data = lookup_username(username);

    let response = build_nip05_response(&queried_name, user_data.as_ref());
    let body = serde_json::to_string(&response).unwrap_or_default();

    Ok(Response::from_status(StatusCode::OK)
        .with_header(header::CONTENT_TYPE, "application/json")
        .with_header("Access-Control-Allow-Origin", "*")
        .with_body(body))
}

fn handle_atproto_did(username: &str) -> Result<Response, Error> {
    let user_data = lookup_username(username);

    match user_data {
        Some(data)
            if data.status == "active"
                && data.atproto_state.as_deref() == Some("ready")
                && data.atproto_did.is_some() =>
        {
            let did = data.atproto_did.unwrap();
            Ok(Response::from_status(StatusCode::OK)
                .with_header(header::CONTENT_TYPE, "text/plain")
                .with_header("Access-Control-Allow-Origin", "*")
                .with_body(did))
        }
        _ => Ok(Response::from_status(StatusCode::NOT_FOUND)
            .with_header(header::CONTENT_TYPE, "text/plain")
            .with_body("")),
    }
}

/// Build NIP-05 response. This is a pure function for easy testing.
///
/// Per NIP-05 spec:
/// - `daniel@divine.video` queries `divine.video/.well-known/nostr.json?name=daniel`
///   and expects `{ "names": { "daniel": "pubkey" } }`
/// - `_@daniel.divine.video` queries `daniel.divine.video/.well-known/nostr.json?name=_`
///   and expects `{ "names": { "_": "pubkey" } }`
///
/// For subdomain requests, the caller looks up the subdomain username in KV,
/// but this function uses `queried_name` in the response.
fn build_nip05_response(queried_name: &str, user_data: Option<&UsernameData>) -> Nip05Response {
    match user_data {
        Some(data) if data.status == "active" => {
            let mut names = std::collections::HashMap::new();
            // Use the queried name in the response (e.g., "_" for subdomain format)
            names.insert(queried_name.to_lowercase(), data.pubkey.clone());

            let relays = if !data.relays.is_empty() {
                let mut relay_map = std::collections::HashMap::new();
                relay_map.insert(data.pubkey.clone(), data.relays.clone());
                Some(relay_map)
            } else {
                None
            };

            Nip05Response { names, relays }
        }
        _ => {
            // Username not found or not active
            Nip05Response {
                names: std::collections::HashMap::new(),
                relays: None,
            }
        }
    }
}

fn lookup_username(username: &str) -> Option<UsernameData> {
    let kv_store = KVStore::open(KV_STORE_NAME).ok()??;
    let key = format!("user:{}", username);
    if let Some(data) = try_kv_lookup(&kv_store, &key) {
        return Some(data);
    }

    // Defensive fallback: strip dots and retry (handles legacy dotted names like lele.pons -> lelepons)
    if username.contains('.') {
        let dotless: String = username.chars().filter(|c| *c != '.').collect();
        let dotless_key = format!("user:{}", dotless);
        return try_kv_lookup(&kv_store, &dotless_key);
    }

    None
}

fn try_kv_lookup(kv_store: &KVStore, key: &str) -> Option<UsernameData> {
    let mut lookup = kv_store.lookup(key).ok()?;
    let body = lookup.take_body().into_bytes();
    serde_json::from_slice(&body).ok()
}

fn serve_profile(_username: &str, _data: &UsernameData, req: Request) -> Result<Response, Error> {
    // Forward to divine-web backend with X-Original-Host and trusted
    // X-Divine-Client-Class headers. The divine-web edge worker handles
    // subdomain profiles by injecting window.__DIVINE_USER__ into the SPA
    // HTML and serving it directly.
    let original_host = req.get_header_str("host").unwrap_or("").to_string();
    let encoding_policy =
        profile_accept_encoding_policy(req.get_method_str(), is_websocket_upgrade(&req));
    let scheme = if req.get_url().scheme() == "http" {
        "http"
    } else {
        "https"
    };
    let mut req = req;
    if encoding_policy.is_some() {
        configure_web_cache_variants(&mut req);
    }
    forward_profile_to_main_backend(&mut req, &original_host, scheme, encoding_policy);
    Ok(req.send(MAIN_BACKEND)?)
}

#[allow(dead_code)]
fn hex_to_npub(hex: &str) -> Result<String, ()> {
    if hex.len() != 64 {
        return Err(());
    }

    let data: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| ())?;

    // Convert 8-bit to 5-bit
    let mut converted = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;

    for value in &data {
        acc = (acc << 8) | (*value as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            converted.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        converted.push(((acc << (5 - bits)) & 31) as u8);
    }

    // Bech32 checksum
    let hrp = "npub";
    let hrp_expand: Vec<u8> = hrp
        .chars()
        .map(|c| c as u8 >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.chars().map(|c| c as u8 & 31))
        .collect();

    let checksum = bech32_checksum(&hrp_expand, &converted);

    // Encode
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut result = String::from("npub1");
    for b in converted.iter().chain(checksum.iter()) {
        result.push(CHARSET[*b as usize] as char);
    }

    Ok(result)
}

#[allow(dead_code)]
fn bech32_checksum(hrp_expand: &[u8], data: &[u8]) -> Vec<u8> {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut values: Vec<u8> = hrp_expand.to_vec();
    values.extend(data);
    values.extend(&[0u8; 6]);

    let mut chk = 1u32;
    for v in &values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (*v as u32);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk ^= 1;

    (0..6)
        .map(|i| ((chk >> (5 * (5 - i))) & 31) as u8)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_links_match_only_public_hosts_and_exact_namespaces() {
        for host in [
            "divine.video",
            "www.divine.video",
            "DIVINE.VIDEO",
            "divine.video:443",
        ] {
            for path in ["/l", "/l/Abc12345", "/api/links", "/api/links/Abc12345"] {
                assert!(is_short_link_route(host, path), "{host} {path}");
            }
            for path in [
                "/login",
                "/lists",
                "/l-other",
                "/api/linkstuff",
                "/video/test",
                "/.well-known/nostr.json",
                "/ap/actor",
            ] {
                assert!(!is_short_link_route(host, path), "{host} {path}");
            }
        }
        for host in [
            "api.divine.video",
            "alice.divine.video",
            "dvines.org",
            "example.com",
            "divine.video.example.com",
        ] {
            assert!(!is_short_link_route(host, "/l/Abc12345"), "{host}");
        }
    }

    #[test]
    fn short_link_backend_uses_the_assigned_origin_and_passes_without_cache_hooks() {
        assert_eq!(
            backend_host_for("link_shortener"),
            "vaguely-robust-ant.edgecompute.app"
        );
        for method in ["GET", "HEAD", "POST", "OPTIONS"] {
            for path in ["/l/Abc12345", "/api/links", "/api/links/Abc12345"] {
                assert_eq!(
                    passthrough_cache_mode(
                        "divine.video",
                        method,
                        path,
                        false,
                        false,
                        "link_shortener"
                    ),
                    PassthroughCacheMode::Pass,
                );
            }
        }
        let headers = passthrough_headers("link_shortener", "www.divine.video", "https");
        assert_eq!(headers.backend_host, "vaguely-robust-ant.edgecompute.app");
        assert_eq!(headers.forwarded_host, "www.divine.video");
        assert_eq!(headers.forwarded_proto, "https");
    }

    #[test]
    fn lnurlp_routes_match_only_canonical_apex_single_segment_read_methods() {
        for host in ["divine.video", "DIVINE.VIDEO", "divine.video:443"] {
            for method in ["GET", "HEAD"] {
                for path in [
                    "/.well-known/lnurlp/alice",
                    "/.well-known/lnurlp/Alice",
                    "/.well-known/lnurlp/alice_123",
                    "/.well-known/lnurlp/alice.bob",
                    "/.well-known/lnurlp/xn--nxasmq6b",
                ] {
                    assert!(
                        is_lnurlp_route(host, method, path),
                        "{host} {method} {path}"
                    );
                }
            }
            for method in [
                "get", "head", "Get", "OPTIONS", "POST", "PUT", "PATCH", "DELETE",
            ] {
                assert!(
                    !is_lnurlp_route(host, method, "/.well-known/lnurlp/alice"),
                    "{host} {method}"
                );
            }
            for path in [
                "/.well-known/lnurlp",
                "/.well-known/lnurlp/",
                "/.well-known/lnurlp/alice/extra",
                "/.well-known/lnurlp/.",
                "/.well-known/lnurlp/..",
                "/.well-known/lnurlp/%2e",
                "/.well-known/lnurlp/%2e%2e",
                "/.well-known/lnurlp/..%2fapi%2fadmin",
                "/.well-known/lnurlp/alice%2fbob",
                "/.well-known/lnurlp/alice%5cbob",
                "/.well-known/lnurlp/alice%00bob",
                "/.well-known/lnurlp/alice%7fbob",
                "/.well-known/nostr.json",
                "/.well-known/webfinger",
                "/.well-known/atproto-did",
                "/.well-known/nodeinfo",
                "/api/lightning/callback/alice",
                "/api/lightning/wallet",
            ] {
                assert!(!is_lnurlp_route(host, "GET", path), "{host} {path}");
            }
        }
        for host in [
            "www.divine.video",
            "dvines.org",
            "api.divine.video",
            "alice.divine.video",
            "names.divine.video",
            "divine.video.",
            "divine.video.example.com",
            "evil-divine.video",
        ] {
            assert!(
                !is_lnurlp_route(host, "GET", "/.well-known/lnurlp/alice"),
                "{host}"
            );
        }
    }

    #[test]
    fn lnurlp_backend_uses_name_server_origin_and_bypasses_cache_and_scraper_block() {
        assert_eq!(backend_host_for(NAME_SERVER_BACKEND), "names.divine.video");
        for method in ["GET", "HEAD"] {
            assert_eq!(
                passthrough_cache_mode(
                    "divine.video",
                    method,
                    "/.well-known/lnurlp/alice",
                    false,
                    false,
                    NAME_SERVER_BACKEND
                ),
                PassthroughCacheMode::Pass,
            );
            assert!(!should_block_scraper_for_host(
                "divine.video",
                method,
                "/.well-known/lnurlp/alice",
                Some("GPTBot/1.0"),
            ));
        }
        let headers = passthrough_headers(NAME_SERVER_BACKEND, "divine.video", "https");
        assert_eq!(headers.backend_host, "names.divine.video");
        assert_eq!(headers.original_host, "divine.video");
        assert_eq!(headers.forwarded_host, "divine.video");
        assert_eq!(headers.forwarded_proto, "https");

        let mut resp = http::Response::builder()
            .header("cache-control", "public, max-age=60")
            .header("cdn-cache-control", "public, max-age=60")
            .header("surrogate-control", "max-age=60")
            .header("access-control-allow-origin", "*")
            .body(())
            .unwrap();
        apply_uncacheable_response_cache_headers(&mut resp, false);
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        assert_eq!(resp.headers().get("cdn-cache-control").unwrap(), "no-store");
        assert!(resp.headers().get("surrogate-control").is_none());
        assert_eq!(
            resp.headers().get("access-control-allow-origin").unwrap(),
            "*"
        );

        apply_uncacheable_response_cache_headers(&mut resp, true);
        assert_eq!(
            resp.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        assert_eq!(resp.headers().get("cdn-cache-control").unwrap(), "no-store");
    }

    #[test]
    fn nutzap_info_api_route_passes_uncached_with_no_store_and_zaps_route_stays_cacheable() {
        let pubkey = "a".repeat(64);
        let uncacheable_paths = [
            format!("/api/users/{pubkey}/events/10019"),
            format!("/api/users/{pubkey}/events/010019"),
            format!("/api/users/{pubkey}/events/+10019"),
            format!("/api/users/{pubkey}/events/%2B10019"),
            format!("/api/users/{pubkey}/events/%31%30%30%31%39"),
            format!("/api/users/{pubkey}/events/1001%39"),
            format!("/api/users/{pubkey}/events/100%319"),
        ];
        for path in &uncacheable_paths {
            assert!(is_user_nutzap_info_path(path), "{path}");
            for host in [
                "api.divine.video",
                "api2.divine.video",
                "relay2.divine.video",
            ] {
                assert!(
                    is_uncacheable_payment_api_route(host, path),
                    "{host} {path}"
                );
                let policy = api_cache_policy(host, "GET", path, false, false);
                assert_eq!(
                    policy,
                    ApiCachePolicy {
                        cacheable: false,
                        fallback_ttl_secs: None,
                    },
                    "{host} {path}"
                );
                assert!(!honors_origin_stale_if_error(
                    host, "GET", path, false, false, policy,
                ));
                let backend = if is_candidate_host(host) {
                    CANDIDATE_API_BACKEND
                } else {
                    FUNNELCAKE_API_BACKEND
                };
                let mode = passthrough_cache_mode(host, "GET", path, false, false, backend);
                assert_eq!(mode, PassthroughCacheMode::Pass, "{host} {path}");
                assert_eq!(stale_if_error_override_secs(mode), None, "{host} {path}");
            }
        }

        // Match the segment boundaries of Funnelcake's Axum route.
        for path in [
            format!("//api/users/{pubkey}/events/10019"),
            format!("/api//users/{pubkey}/events/10019"),
            format!("/api/users//{pubkey}/events/10019"),
            format!("/api/users/{pubkey}/events//10019"),
            format!("/api/users/{pubkey}/events/10019/"),
            format!("/api/users/{pubkey}/events/10019%2f"),
            format!("/api/users/{pubkey}/%65vents/10019"),
            format!("/api/users/{pubkey}/events%2F10019"),
            format!("/api/users/{pubkey}/events/11019"),
            format!("/api/users/{pubkey}/events/malformed19"),
        ] {
            assert!(!is_user_nutzap_info_path(&path), "{path}");
        }

        // Other kinds and video zaps keep the standard cache policy.
        for path in [
            format!("/api/users/{pubkey}/events/10002"),
            format!("/api/users/{pubkey}/events/%31%30%30%30%32"),
            format!("/api/users/{pubkey}/events/%311019"),
            format!("/api/videos/{pubkey}/zaps"),
        ] {
            assert!(!is_user_nutzap_info_path(&path), "{path}");
            let policy = api_cache_policy("api.divine.video", "GET", &path, false, false);
            assert_eq!(
                policy,
                ApiCachePolicy {
                    cacheable: true,
                    fallback_ttl_secs: Some(30),
                },
                "{path}"
            );
            assert!(honors_origin_stale_if_error(
                "api.divine.video",
                "GET",
                &path,
                false,
                false,
                policy,
            ));
            let mode = passthrough_cache_mode(
                "api.divine.video",
                "GET",
                &path,
                false,
                false,
                FUNNELCAKE_API_BACKEND,
            );
            assert_eq!(
                mode,
                PassthroughCacheMode::Cacheable {
                    fallback_ttl_secs: Some(30),
                    honors_origin_stale_if_error: true,
                },
                "{path}"
            );
            assert_eq!(
                stale_if_error_override_secs(mode),
                Some(EDGE_STALE_IF_ERROR_SECS),
                "{path}"
            );
        }

        // Defense-in-depth response header enforcement on kind-10019 responses:
        // strips edge cache tags/surrogate headers and preserves private on 403/auth.
        let mut resp_ok = http::Response::builder()
            .header("cache-control", "public, max-age=60")
            .header("surrogate-control", "max-age=60")
            .header("surrogate-key", "user-aaa")
            .header("cdn-tag", "user-aaa")
            .header("expires", "Wed, 21 Oct 2026 07:28:00 GMT")
            .body(())
            .unwrap();
        apply_uncacheable_response_cache_headers(&mut resp_ok, false);
        assert_eq!(resp_ok.headers().get("cache-control").unwrap(), "no-store");
        assert_eq!(
            resp_ok.headers().get("cdn-cache-control").unwrap(),
            "no-store"
        );
        assert!(resp_ok.headers().get("surrogate-control").is_none());
        assert!(resp_ok.headers().get("surrogate-key").is_none());
        assert!(resp_ok.headers().get("cdn-tag").is_none());
        assert!(resp_ok.headers().get("expires").is_none());

        let mut resp_private = http::Response::builder()
            .header("cache-control", "private, no-store")
            .header("surrogate-control", "max-age=60")
            .body(())
            .unwrap();
        apply_uncacheable_response_cache_headers(&mut resp_private, false);
        assert_eq!(
            resp_private.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        assert_eq!(
            resp_private.headers().get("cdn-cache-control").unwrap(),
            "no-store"
        );
    }

    impl PassthroughHeaderTarget for http::Request<()> {
        fn header_values(&self, name: HeaderName) -> impl Iterator<Item = &HeaderValue> {
            self.headers().get_all(name).into_iter()
        }

        fn remove_header_by_name(&mut self, name: &'static str) {
            self.headers_mut().remove(name);
        }

        fn overwrite_header(&mut self, name: &'static str, value: &str) {
            self.headers_mut().insert(
                http::header::HeaderName::from_static(name),
                http::header::HeaderValue::from_str(value).unwrap(),
            );
        }
    }

    impl PassthroughHeaderTarget for http::Response<()> {
        fn header_values(&self, name: HeaderName) -> impl Iterator<Item = &HeaderValue> {
            self.headers().get_all(name).into_iter()
        }

        fn remove_header_by_name(&mut self, name: &'static str) {
            self.headers_mut().remove(name);
        }

        fn overwrite_header(&mut self, name: &'static str, value: &str) {
            self.headers_mut().insert(
                http::header::HeaderName::from_static(name),
                http::header::HeaderValue::from_str(value).unwrap(),
            );
        }
    }

    fn make_active_user(pubkey: &str, relays: Vec<String>) -> UsernameData {
        UsernameData {
            pubkey: pubkey.to_string(),
            relays,
            status: "active".to_string(),
            atproto_did: None,
            atproto_state: None,
        }
    }

    fn make_inactive_user(pubkey: &str) -> UsernameData {
        UsernameData {
            pubkey: pubkey.to_string(),
            relays: vec![],
            status: "inactive".to_string(),
            atproto_did: None,
            atproto_state: None,
        }
    }

    fn make_atproto_user(pubkey: &str, did: &str, state: &str) -> UsernameData {
        UsernameData {
            pubkey: pubkey.to_string(),
            relays: vec![],
            status: "active".to_string(),
            atproto_did: Some(did.to_string()),
            atproto_state: Some(state.to_string()),
        }
    }

    #[test]
    fn test_build_nip05_response_subdomain_with_underscore() {
        // Scenario: _@daniel.divine.video
        // Request: daniel.divine.video/.well-known/nostr.json?name=_
        // Caller looks up "daniel" in KV, passes user_data here with queried_name="_"
        let user = make_active_user("abc123pubkey", vec![]);
        let response = build_nip05_response("_", Some(&user));

        assert_eq!(response.names.len(), 1);
        assert_eq!(response.names.get("_"), Some(&"abc123pubkey".to_string()));
        assert!(response.relays.is_none());
    }

    #[test]
    fn test_build_nip05_response_subdomain_with_username() {
        // Scenario: daniel@daniel.divine.video (querying own name on subdomain)
        // Request: daniel.divine.video/.well-known/nostr.json?name=daniel
        let user = make_active_user("abc123pubkey", vec![]);
        let response = build_nip05_response("daniel", Some(&user));

        assert_eq!(response.names.len(), 1);
        assert_eq!(
            response.names.get("daniel"),
            Some(&"abc123pubkey".to_string())
        );
    }

    #[test]
    fn test_build_nip05_response_with_relays() {
        let relays = vec![
            "wss://relay.divine.video".to_string(),
            "wss://relay.damus.io".to_string(),
        ];
        let user = make_active_user("abc123pubkey", relays.clone());
        let response = build_nip05_response("_", Some(&user));

        assert_eq!(response.names.get("_"), Some(&"abc123pubkey".to_string()));
        assert!(response.relays.is_some());
        let relay_map = response.relays.unwrap();
        assert_eq!(relay_map.get("abc123pubkey"), Some(&relays));
    }

    #[test]
    fn test_build_nip05_response_user_not_found() {
        let response = build_nip05_response("_", None);

        assert!(response.names.is_empty());
        assert!(response.relays.is_none());
    }

    #[test]
    fn test_build_nip05_response_user_inactive() {
        let user = make_inactive_user("abc123pubkey");
        let response = build_nip05_response("_", Some(&user));

        assert!(response.names.is_empty());
        assert!(response.relays.is_none());
    }

    #[test]
    fn test_build_nip05_response_case_insensitive() {
        // Queried name should be lowercased in response
        let user = make_active_user("abc123pubkey", vec![]);
        let response = build_nip05_response("DANIEL", Some(&user));

        assert_eq!(
            response.names.get("daniel"),
            Some(&"abc123pubkey".to_string())
        );
        assert!(!response.names.contains_key("DANIEL"));
    }

    #[test]
    fn test_parse_webfinger_resource_accepts_owned_domains() {
        assert_eq!(
            parse_webfinger_resource("acct:alice@divine.video"),
            WebFingerLookup::Lookup("alice".to_string())
        );
        assert_eq!(
            parse_webfinger_resource("acct:alice@dvines.org"),
            WebFingerLookup::Lookup("alice".to_string())
        );
    }

    #[test]
    fn test_parse_webfinger_resource_accepts_bare_username() {
        assert_eq!(
            parse_webfinger_resource("alice"),
            WebFingerLookup::Lookup("alice".to_string())
        );
        assert_eq!(
            parse_webfinger_resource("acct:alice"),
            WebFingerLookup::Lookup("alice".to_string())
        );
    }

    #[test]
    fn test_parse_webfinger_resource_rejects_foreign_domains() {
        assert_eq!(
            parse_webfinger_resource("acct:alice@evil.com"),
            WebFingerLookup::NotFound
        );
        assert_eq!(
            parse_webfinger_resource("acct:alice@divine.video.evil.com"),
            WebFingerLookup::NotFound
        );
    }

    #[test]
    fn test_parse_webfinger_resource_accepts_mixed_case_owned_domain() {
        assert_eq!(
            parse_webfinger_resource("acct:ALICE@DIVINE.VIDEO"),
            WebFingerLookup::Lookup("alice".to_string())
        );
    }

    #[test]
    fn test_parse_webfinger_resource_rejects_missing_user() {
        assert_eq!(parse_webfinger_resource(""), WebFingerLookup::BadRequest);
        assert_eq!(
            parse_webfinger_resource("acct:@divine.video"),
            WebFingerLookup::BadRequest
        );
    }

    #[test]
    fn test_build_webfinger_jrd_uses_canonical_subject() {
        let jrd = build_webfinger_jrd("alice");

        assert_eq!(jrd["subject"], "acct:alice@divine.video");
        assert_eq!(jrd["aliases"][0], "https://alice.divine.video");
        assert_eq!(jrd["aliases"][1], "https://divine.video/ap/users/alice");
        assert_eq!(
            jrd["links"][1]["href"],
            "https://divine.video/ap/users/alice"
        );
    }

    #[test]
    fn test_classify_host_apex() {
        assert_eq!(classify_host("divine.video"), HostType::Apex);
        assert_eq!(classify_host("dvines.org"), HostType::Apex);
    }

    #[test]
    fn test_classify_host_with_port() {
        assert_eq!(classify_host("divine.video:443"), HostType::Apex);
        assert_eq!(
            classify_host("daniel.divine.video:8080"),
            HostType::Username("daniel".to_string())
        );
    }

    #[test]
    fn candidate_hosts_use_isolated_origin_and_preserve_public_auth_host() {
        for host in [
            "api2.divine.video",
            "relay2.divine.video",
            "API2.DIVINE.VIDEO:443",
        ] {
            assert!(is_candidate_host(host));
            let headers = passthrough_headers(CANDIDATE_API_BACKEND, host, "https");
            assert_eq!(headers.backend_host, "relay2.divine.video");
            assert_eq!(headers.original_host, host);
            assert_eq!(headers.forwarded_host, host);
            assert_eq!(
                passthrough_cache_mode(
                    host,
                    "GET",
                    "/api/videos",
                    false,
                    false,
                    CANDIDATE_API_BACKEND
                ),
                PassthroughCacheMode::Pass
            );
        }
        for host in [
            "api.divine.video",
            "relay.divine.video",
            "api2.dvines.org",
            "api2.divine.video.example.com",
            "api2.divine.video.",
            "evilapi2.divine.video",
            "api2.evildivine.video",
        ] {
            assert!(!is_candidate_host(host));
        }
        assert_eq!(
            backend_host_for(FUNNELCAKE_API_BACKEND),
            "relay.divine.video"
        );
    }

    #[test]
    fn candidate_names_cannot_be_claimed_as_username_routes() {
        for host in [
            "api2.divine.video",
            "relay2.divine.video",
            "api2.dvines.org",
            "relay2.dvines.org",
        ] {
            assert!(matches!(classify_host(host), HostType::System(_)));
        }
    }

    #[test]
    fn test_classify_host_system_subdomain() {
        assert_eq!(
            classify_host("www.divine.video"),
            HostType::System("www".to_string())
        );
        assert_eq!(
            classify_host("api.divine.video"),
            HostType::System("api".to_string())
        );
        assert_eq!(
            classify_host("relay.divine.video"),
            HostType::System("relay".to_string())
        );
        assert_eq!(
            classify_host("media.divine.video"),
            HostType::System("media".to_string())
        );
    }

    #[test]
    fn test_stream_host_is_retired_not_a_username() {
        assert_eq!(
            classify_host("stream.divine.video"),
            HostType::System("stream".to_string())
        );
        assert_eq!(
            classify_host("stream.dvines.org"),
            HostType::System("stream".to_string())
        );
        assert!(is_retired_system_subdomain("stream"));
        assert!(is_retired_system_subdomain("STREAM"));
        assert!(!is_retired_system_subdomain("cdn"));
        assert!(!is_retired_system_subdomain("media"));
    }

    #[test]
    fn test_retired_system_subdomains_remain_reserved() {
        let system_set: HashSet<&str> = SYSTEM_SUBDOMAINS.iter().copied().collect();

        for retired in RETIRED_SYSTEM_SUBDOMAINS {
            assert!(
                system_set.contains(retired),
                "retired system subdomain must stay reserved: {retired}"
            );
        }
    }

    #[test]
    fn test_retired_system_response_returns_gone() {
        let (status, content_type, body) = retired_system_response_spec();

        assert_eq!(status, StatusCode::GONE);
        assert_eq!(content_type, "text/plain; charset=utf-8");
        assert_eq!(body, "Gone\n");
    }

    #[test]
    fn test_classify_host_username_subdomain() {
        assert_eq!(
            classify_host("daniel.divine.video"),
            HostType::Username("daniel".to_string())
        );
        assert_eq!(
            classify_host("bob.dvines.org"),
            HostType::Username("bob".to_string())
        );
    }

    #[test]
    fn test_classify_host_username_case_insensitive() {
        // Subdomain is lowercased, but domain check is case-sensitive
        // (hostnames come lowercase from HTTP headers in practice)
        assert_eq!(
            classify_host("DANIEL.divine.video"),
            HostType::Username("daniel".to_string())
        );
    }

    #[test]
    fn test_classify_host_multi_level() {
        assert_eq!(classify_host("foo.bar.divine.video"), HostType::MultiLevel);
        assert_eq!(classify_host("a.b.c.dvines.org"), HostType::MultiLevel);
    }

    #[test]
    fn test_classify_host_unknown_domain() {
        // Unknown domains return Apex to trigger passthrough to main backend
        assert_eq!(classify_host("example.com"), HostType::Apex);
        assert_eq!(classify_host("foo.example.com"), HostType::Apex);
    }

    #[test]
    fn test_hex_to_npub_valid() {
        // Known test vector
        let hex = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d";
        let result = hex_to_npub(hex);
        assert!(result.is_ok());
        let npub = result.unwrap();
        assert!(npub.starts_with("npub1"));
        assert_eq!(npub.len(), 63); // npub1 + 58 chars
    }

    #[test]
    fn test_hex_to_npub_invalid_length() {
        assert!(hex_to_npub("abc").is_err());
        assert!(hex_to_npub("").is_err());
        assert!(hex_to_npub("abc123").is_err());
    }

    #[test]
    fn test_hex_to_npub_invalid_hex() {
        // 64 chars but not valid hex
        let invalid = "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg";
        assert!(hex_to_npub(invalid).is_err());
    }

    #[test]
    fn test_handle_atproto_did_ready_user() {
        let user = make_atproto_user("abc123pubkey", "did:plc:abc123", "ready");
        assert_eq!(user.status, "active");
        assert_eq!(user.atproto_state.as_deref(), Some("ready"));
        assert_eq!(user.atproto_did.as_deref(), Some("did:plc:abc123"));
    }

    #[test]
    fn test_atproto_not_ready() {
        let user = make_atproto_user("abc123pubkey", "did:plc:abc123", "pending");
        assert_ne!(user.atproto_state.as_deref(), Some("ready"));
    }

    #[test]
    fn test_atproto_disabled() {
        let user = make_atproto_user("abc123pubkey", "did:plc:abc123", "disabled");
        assert_ne!(user.atproto_state.as_deref(), Some("ready"));
    }

    #[test]
    fn test_atproto_no_did() {
        let user = make_active_user("abc123pubkey", vec![]);
        assert!(user.atproto_did.is_none());
    }

    #[test]
    fn test_atproto_inactive_user() {
        let mut user = make_atproto_user("abc123pubkey", "did:plc:abc123", "ready");
        user.status = "revoked".to_string();
        assert_ne!(user.status, "active");
    }

    #[test]
    fn test_nip05_still_works_with_atproto_fields() {
        let user = make_atproto_user("abc123pubkey", "did:plc:abc123", "ready");
        let response = build_nip05_response("_", Some(&user));
        assert_eq!(response.names.get("_"), Some(&"abc123pubkey".to_string()));
    }

    #[test]
    fn test_username_data_deserialize_without_atproto() {
        let json = r#"{"pubkey":"abc123","relays":[],"status":"active"}"#;
        let data: UsernameData = serde_json::from_str(json).unwrap();
        assert!(data.atproto_did.is_none());
        assert!(data.atproto_state.is_none());
    }

    #[test]
    fn test_username_data_deserialize_with_atproto() {
        let json = r#"{"pubkey":"abc123","relays":[],"status":"active","atproto_did":"did:plc:abc123","atproto_state":"ready"}"#;
        let data: UsernameData = serde_json::from_str(json).unwrap();
        assert_eq!(data.atproto_did.as_deref(), Some("did:plc:abc123"));
        assert_eq!(data.atproto_state.as_deref(), Some("ready"));
    }

    #[test]
    fn test_username_data_deserialize_with_null_atproto() {
        let json = r#"{"pubkey":"abc123","relays":[],"status":"active","atproto_did":null,"atproto_state":null}"#;
        let data: UsernameData = serde_json::from_str(json).unwrap();
        assert!(data.atproto_did.is_none());
        assert!(data.atproto_state.is_none());
    }

    #[test]
    fn test_classify_host_new_system_subdomains() {
        assert_eq!(
            classify_host("names.divine.video"),
            HostType::System("names".to_string())
        );
        assert_eq!(
            classify_host("login.divine.video"),
            HostType::System("login".to_string())
        );
        assert_eq!(
            classify_host("pds.divine.video"),
            HostType::System("pds".to_string())
        );
        assert_eq!(
            classify_host("feed.divine.video"),
            HostType::System("feed".to_string())
        );
        assert_eq!(
            classify_host("labeler.divine.video"),
            HostType::System("labeler".to_string())
        );
    }

    #[test]
    fn test_classify_host_invite_subdomain() {
        assert_eq!(
            classify_host("invite.divine.video"),
            HostType::System("invite".to_string())
        );
        assert_eq!(
            classify_host("invite.dvines.org"),
            HostType::System("invite".to_string())
        );
    }

    #[test]
    fn test_fastly_manifest_defines_runtime_backends() {
        let fastly_toml = include_str!("../fastly.toml");

        for backend in [
            MAIN_BACKEND,
            BLOSSOM_BACKEND,
            INVITE_BACKEND,
            FUNNELCAKE_API_BACKEND,
            CANDIDATE_API_BACKEND,
            MOBILE_API_BACKEND,
            SOUND_PROXY_BACKEND,
            ACTIVITYPUB_BACKEND,
            NAME_SERVER_BACKEND,
        ] {
            let local_backend = format!("[local_server.backends.{backend}]");
            let setup_backend = format!("[setup.backends.{backend}]");

            assert!(
                fastly_toml.contains(&local_backend),
                "missing local backend definition for {backend}"
            );
            assert!(
                fastly_toml.contains(&setup_backend),
                "missing setup backend definition for {backend}"
            );
        }
    }

    #[test]
    fn test_api_backend_routes_only_mobile_moderation_contract_to_worker() {
        for (method, path) in [
            ("GET", "/v1/account/moderation-status"),
            ("POST", "/v1/minor-review-cases/greenlight"),
            ("POST", "/v1/minor-review-cases/case-123/parent-contact"),
            ("POST", "/v1/minor-review-cases/case-123/parent-consent"),
            ("POST", "/api/zendesk/pre-auth"),
            ("OPTIONS", "/v1/minor-review-cases/greenlight"),
            ("OPTIONS", "/v1/account/moderation-status"),
            ("OPTIONS", "/v1/minor-review-cases/case-123/parent-contact"),
            ("OPTIONS", "/v1/minor-review-cases/case-123/parent-consent"),
            ("OPTIONS", "/api/zendesk/pre-auth"),
        ] {
            assert_eq!(
                api_backend_for(CANONICAL_API_HOST, method, path),
                MOBILE_API_BACKEND
            );
        }
    }

    #[test]
    fn test_api_backend_keeps_unrelated_and_wrong_method_requests_on_funnelcake() {
        for (method, path) in [
            ("GET", "/v1/minor-review-cases/greenlight"),
            ("POST", "/v1/minor-review-cases/greenlight/extra"),
            ("POST", "/v1/account/moderation-status"),
            ("GET", "/v1/minor-review-cases/case-123/parent-contact"),
            ("GET", "/v1/minor-review-cases/case-123/parent-consent"),
            ("POST", "/v1/minor-review-cases//parent-consent"),
            ("POST", "/v1/minor-review-cases/case/extra/parent-consent"),
            ("POST", "/v1/minor-review-cases//parent-contact"),
            ("POST", "/v1/minor-review-cases/case/extra/parent-contact"),
            ("GET", "/api/zendesk/pre-auth"),
            ("GET", "/api/search"),
            ("POST", "/api/events"),
        ] {
            assert_eq!(
                api_backend_for(CANONICAL_API_HOST, method, path),
                FUNNELCAKE_API_BACKEND
            );
        }
    }

    #[test]
    fn test_api_backend_keeps_mobile_routes_on_funnelcake_for_other_hosts() {
        for host in ["api.dvines.org", "api.example.com"] {
            assert_eq!(
                api_backend_for(host, "GET", "/v1/account/moderation-status"),
                FUNNELCAKE_API_BACKEND
            );
        }
    }

    #[test]
    fn test_api_backend_accepts_canonical_host_variants() {
        for host in ["API.divine.video", "api.divine.video:443"] {
            assert_eq!(classify_host(host), HostType::System("api".to_string()));
            assert_eq!(
                api_backend_for(host, "GET", "/v1/account/moderation-status"),
                MOBILE_API_BACKEND
            );
        }
    }

    #[test]
    fn test_api_cache_policy_skips_public_relay_get_requests() {
        let policy = api_cache_policy("relay.divine.video", "GET", "/api/search", false, false);

        assert!(!policy.cacheable);
        assert_eq!(policy.fallback_ttl_secs, None);
    }

    #[test]
    fn test_api_cache_policy_skips_non_get_requests() {
        let policy = api_cache_policy("relay.divine.video", "POST", "/api/search", false, false);

        assert!(!policy.cacheable);
        assert_eq!(policy.fallback_ttl_secs, None);
    }

    #[test]
    fn test_api_cache_policy_skips_authorized_requests() {
        let policy = api_cache_policy("relay.divine.video", "GET", "/api/search", true, false);

        assert!(!policy.cacheable);
        assert_eq!(policy.fallback_ttl_secs, None);
    }

    #[test]
    fn test_api_cache_policy_skips_api_docs() {
        let policy = api_cache_policy("relay.divine.video", "GET", "/api/docs", false, false);

        assert!(!policy.cacheable);
        assert_eq!(policy.fallback_ttl_secs, None);
    }

    #[test]
    fn test_api_cache_policy_skips_websocket_upgrades() {
        let policy = api_cache_policy("relay.divine.video", "GET", "/api/search", false, true);

        assert!(!policy.cacheable);
        assert_eq!(policy.fallback_ttl_secs, None);
    }

    #[test]
    fn test_api_cache_policy_skips_non_api_hosts() {
        let policy = api_cache_policy("www.divine.video", "GET", "/api/search", false, false);

        assert!(!policy.cacheable);
        assert_eq!(policy.fallback_ttl_secs, None);
    }

    #[test]
    fn test_api_cache_policy_caches_api_subdomain() {
        let policy = api_cache_policy("api.divine.video", "GET", "/api/search", false, false);

        assert!(policy.cacheable);
        assert_eq!(policy.fallback_ttl_secs, Some(30));
    }

    #[test]
    fn test_sound_proxy_endpoints_route_to_sound_proxy_backend() {
        for path in [
            "/api/sounds/providers",
            "/api/sounds/trending",
            "/api/sounds/evt123/videos",
        ] {
            assert_eq!(
                api_backend_for(CANONICAL_API_HOST, "GET", path),
                SOUND_PROXY_BACKEND,
                "{path} should route to the sound proxy"
            );
        }
    }

    #[test]
    fn test_sound_proxy_cutover_is_limited_to_get_and_options() {
        // README documents these as GET. OPTIONS must reach the proxy so its
        // preflight answer is what browsers see; every other method belongs to
        // Funnelcake, matching the method-gated mobile API block above.
        for method in ["GET", "OPTIONS"] {
            for path in [
                "/api/sounds/providers",
                "/api/sounds/trending",
                "/api/sounds/evt123/videos",
            ] {
                assert_eq!(
                    api_backend_for(CANONICAL_API_HOST, method, path),
                    SOUND_PROXY_BACKEND,
                    "{method} {path} should reach the sound proxy"
                );
            }
        }

        for method in ["POST", "PUT", "PATCH", "DELETE", "HEAD"] {
            for path in [
                "/api/sounds/providers",
                "/api/sounds/trending",
                "/api/sounds/evt123/videos",
            ] {
                assert_eq!(
                    api_backend_for(CANONICAL_API_HOST, method, path),
                    FUNNELCAKE_API_BACKEND,
                    "{method} {path} is not part of the cutover"
                );
            }
        }
    }

    #[test]
    fn test_sound_proxy_paths_bypass_fastly_cache() {
        // sounds.divine.video is already cached by Cloudflare according to the
        // origin's Cache-Control headers. Do not layer Fastly's API cache or
        // 24-hour stale-if-error window on top of that contract.
        for path in [
            "/api/sounds/providers",
            "/api/sounds/trending",
            "/api/sounds/evt123/videos",
        ] {
            assert_eq!(
                passthrough_cache_mode(
                    CANONICAL_API_HOST,
                    "GET",
                    path,
                    false,
                    false,
                    SOUND_PROXY_BACKEND,
                ),
                PassthroughCacheMode::Pass,
                "{path} should rely on the origin cache policy"
            );
        }
    }

    #[test]
    fn test_sound_proxy_cutover_is_scoped_to_the_canonical_api_host() {
        // classify_host maps `api` on either owned apex to System("api"), so
        // without the canonical-host gate in api_backend_for this cutover would
        // silently divert api.dvines.org too. That domain serves today and is
        // not part of this change.
        for path in [
            "/api/sounds/providers",
            "/api/sounds/trending",
            "/api/sounds/evt123/videos",
        ] {
            assert_eq!(
                api_backend_for("api.dvines.org", "GET", path),
                FUNNELCAKE_API_BACKEND,
                "{path} on api.dvines.org must stay on Funnelcake"
            );
        }
    }

    #[test]
    fn test_unimplemented_sound_paths_stay_on_funnelcake_backend() {
        // /api/sounds is a live Funnelcake endpoint and the upstream for the
        // proxy's own trending handler; the proxy 404s it.
        for path in [
            "/api/sounds",
            "/api/sounds/",
            "/api/sounds/evt123",
            "/api/sounds/evt123/stats",
            "/api/sounds/evt123/videos/extra",
            "/api/sounds//videos",
            "/api/sounds/providers/",
            "/api/sounds/providers/extra",
            "/api/sounds/search",
            "/api/sounds/searching",
            "/api/sounds/trending/weekly",
        ] {
            assert_eq!(
                api_backend_for(CANONICAL_API_HOST, "GET", path),
                FUNNELCAKE_API_BACKEND,
                "{path} is not implemented by the sound proxy"
            );
        }
    }

    #[test]
    fn test_api_non_sound_paths_still_route_to_funnelcake_backend() {
        assert_eq!(
            api_backend_for(CANONICAL_API_HOST, "GET", "/api/search"),
            FUNNELCAKE_API_BACKEND
        );
        assert_eq!(
            api_backend_for(CANONICAL_API_HOST, "GET", "/api/events"),
            FUNNELCAKE_API_BACKEND
        );
        assert_eq!(
            api_backend_for(CANONICAL_API_HOST, "GET", "/api/sounds-v2"),
            FUNNELCAKE_API_BACKEND
        );
    }

    #[test]
    fn test_sound_proxy_backend_host_matches_deployed_worker_route() {
        assert_eq!(backend_host_for(SOUND_PROXY_BACKEND), "sounds.divine.video");
    }

    #[test]
    fn test_passthrough_cache_mode_passes_public_well_known_paths() {
        assert_eq!(
            passthrough_cache_mode(
                "divine.video",
                "GET",
                "/.well-known/webfinger",
                false,
                false,
                MAIN_BACKEND,
            ),
            PassthroughCacheMode::Pass
        );
        assert_eq!(
            passthrough_cache_mode(
                "api.divine.video",
                "GET",
                "/.well-known/assetlinks.json",
                false,
                false,
                FUNNELCAKE_API_BACKEND,
            ),
            PassthroughCacheMode::Pass
        );
    }

    #[test]
    fn test_passthrough_cache_mode_passes_websocket_upgrades() {
        assert_eq!(
            passthrough_cache_mode(
                "relay.divine.video",
                "GET",
                "/api/search",
                false,
                true,
                MAIN_BACKEND,
            ),
            PassthroughCacheMode::Pass
        );
    }

    #[test]
    fn test_passthrough_cache_mode_passes_non_cacheable_api_requests() {
        assert_eq!(
            passthrough_cache_mode(
                "api.divine.video",
                "GET",
                "/api/search",
                true,
                false,
                FUNNELCAKE_API_BACKEND,
            ),
            PassthroughCacheMode::Pass
        );
        assert_eq!(
            passthrough_cache_mode(
                "api.divine.video",
                "POST",
                "/api/events",
                false,
                false,
                FUNNELCAKE_API_BACKEND,
            ),
            PassthroughCacheMode::Pass
        );
        assert_eq!(
            passthrough_cache_mode(
                "api.divine.video",
                "GET",
                "/api/docs",
                false,
                false,
                FUNNELCAKE_API_BACKEND,
            ),
            PassthroughCacheMode::Pass
        );
    }

    #[test]
    fn test_passthrough_cache_mode_passes_mobile_api_requests() {
        for (method, path, has_authorization) in [
            ("GET", "/v1/account/moderation-status", true),
            ("GET", "/v1/account/moderation-status", false),
            (
                "POST",
                "/v1/minor-review-cases/case-123/parent-contact",
                true,
            ),
            ("POST", "/api/zendesk/pre-auth", true),
            ("OPTIONS", "/v1/account/moderation-status", false),
        ] {
            assert_eq!(
                passthrough_cache_mode(
                    "api.divine.video",
                    method,
                    path,
                    has_authorization,
                    false,
                    MOBILE_API_BACKEND,
                ),
                PassthroughCacheMode::Pass
            );
        }
    }

    #[test]
    fn test_passthrough_cache_mode_does_not_pass_unrelated_v1_requests() {
        assert_eq!(
            passthrough_cache_mode(
                "api.divine.video",
                "GET",
                "/v1/unrelated",
                false,
                false,
                FUNNELCAKE_API_BACKEND,
            ),
            PassthroughCacheMode::Cacheable {
                fallback_ttl_secs: None,
                honors_origin_stale_if_error: false,
            }
        );
    }

    #[test]
    fn test_passthrough_cache_mode_passes_authenticated_rss_requests() {
        assert_eq!(
            passthrough_cache_mode(
                "api.divine.video",
                "GET",
                "/feed/global.xml",
                true,
                false,
                FUNNELCAKE_API_BACKEND,
            ),
            PassthroughCacheMode::Pass
        );
    }

    #[test]
    fn test_passthrough_cache_mode_passes_non_get_rss_requests() {
        assert_eq!(
            passthrough_cache_mode(
                "api.divine.video",
                "POST",
                "/feed/global.xml",
                false,
                false,
                FUNNELCAKE_API_BACKEND,
            ),
            PassthroughCacheMode::Pass
        );
    }

    #[test]
    fn test_passthrough_cache_mode_does_not_honor_rss_outside_api_host() {
        assert_eq!(
            passthrough_cache_mode(
                "www.divine.video",
                "GET",
                "/feed/global.xml",
                false,
                false,
                MAIN_BACKEND,
            ),
            PassthroughCacheMode::Cacheable {
                fallback_ttl_secs: None,
                honors_origin_stale_if_error: false,
            }
        );
    }

    #[test]
    fn test_passthrough_cache_mode_caches_public_api_gets() {
        assert_eq!(
            passthrough_cache_mode(
                "api.divine.video",
                "GET",
                "/api/search",
                false,
                false,
                FUNNELCAKE_API_BACKEND,
            ),
            PassthroughCacheMode::Cacheable {
                fallback_ttl_secs: Some(30),
                honors_origin_stale_if_error: true,
            }
        );
    }

    #[test]
    fn test_restorations_keep_short_edge_cache_without_stale_fallback() {
        let cache_mode = passthrough_cache_mode(
            "api.divine.video",
            "GET",
            "/api/videos/recent-restorations",
            false,
            false,
            FUNNELCAKE_API_BACKEND,
        );
        assert_eq!(
            cache_mode,
            PassthroughCacheMode::Cacheable {
                fallback_ttl_secs: Some(30),
                honors_origin_stale_if_error: false,
            }
        );
        assert_eq!(stale_if_error_override_secs(cache_mode), Some(0));
    }

    #[test]
    fn test_passthrough_cache_mode_honors_origin_stale_if_error_for_public_rss() {
        assert_eq!(
            passthrough_cache_mode(
                "api.divine.video",
                "GET",
                "/feed/global.xml",
                false,
                false,
                FUNNELCAKE_API_BACKEND,
            ),
            PassthroughCacheMode::Cacheable {
                fallback_ttl_secs: None,
                honors_origin_stale_if_error: true,
            }
        );
    }

    #[test]
    fn test_passthrough_cache_mode_uses_default_cache_for_regular_passthrough() {
        assert_eq!(
            passthrough_cache_mode("www.divine.video", "GET", "/", false, false, MAIN_BACKEND),
            PassthroughCacheMode::Cacheable {
                fallback_ttl_secs: None,
                honors_origin_stale_if_error: false,
            }
        );
    }

    #[test]
    fn test_after_send_hook_is_limited_to_api_fallback_and_serve_stale_paths() {
        assert!(!should_register_cache_hook(None, false));
        assert!(should_register_cache_hook(Some(30), false));
        assert!(should_register_cache_hook(None, true));
    }

    #[test]
    fn test_stale_if_error_override_pins_eligible_edge_window() {
        assert_eq!(
            stale_if_error_override_secs(PassthroughCacheMode::Cacheable {
                fallback_ttl_secs: None,
                honors_origin_stale_if_error: true,
            }),
            Some(86_400)
        );
        assert_eq!(
            stale_if_error_override_secs(PassthroughCacheMode::Cacheable {
                fallback_ttl_secs: None,
                honors_origin_stale_if_error: false,
            }),
            Some(0)
        );
        assert_eq!(
            stale_if_error_override_secs(PassthroughCacheMode::Pass),
            None
        );
    }

    #[test]
    fn test_rss_feed_path_matches_feed_children_only() {
        assert!(is_rss_feed_path("/feed/global.xml"));
        assert!(is_rss_feed_path("/feed/users/alice"));
        assert!(!is_rss_feed_path("/feed"));
        assert!(!is_rss_feed_path("/feedback"));
    }

    #[test]
    fn test_honors_origin_stale_if_error_for_cacheable_api_requests() {
        let policy = api_cache_policy("api.divine.video", "GET", "/api/search", false, false);

        assert!(honors_origin_stale_if_error(
            "api.divine.video",
            "GET",
            "/api/search",
            false,
            false,
            policy,
        ));
    }

    #[test]
    fn test_honors_origin_stale_if_error_for_public_rss_requests() {
        let policy = api_cache_policy("api.divine.video", "GET", "/feed/global.xml", false, false);

        assert!(honors_origin_stale_if_error(
            "api.divine.video",
            "GET",
            "/feed/global.xml",
            false,
            false,
            policy,
        ));
    }

    #[test]
    fn test_does_not_honor_origin_stale_if_error_for_pass_api_requests() {
        for (method, path, has_authorization, is_websocket_upgrade) in [
            ("GET", "/api/search", true, false),
            ("GET", "/api/search", false, true),
            ("POST", "/api/events", false, false),
            ("GET", "/api/docs", false, false),
        ] {
            let policy = api_cache_policy(
                "api.divine.video",
                method,
                path,
                has_authorization,
                is_websocket_upgrade,
            );

            assert!(!honors_origin_stale_if_error(
                "api.divine.video",
                method,
                path,
                has_authorization,
                is_websocket_upgrade,
                policy,
            ));
        }
    }

    #[test]
    fn test_does_not_honor_origin_stale_if_error_for_ineligible_rss_requests() {
        for (has_authorization, is_websocket_upgrade) in [(true, false), (false, true)] {
            let policy = api_cache_policy(
                "api.divine.video",
                "GET",
                "/feed/global.xml",
                has_authorization,
                is_websocket_upgrade,
            );

            assert!(!honors_origin_stale_if_error(
                "api.divine.video",
                "GET",
                "/feed/global.xml",
                has_authorization,
                is_websocket_upgrade,
                policy,
            ));
        }
    }

    #[test]
    fn test_does_not_honor_origin_stale_if_error_outside_api_host() {
        for (host, path) in [
            ("divine.video", "/api/search"),
            ("www.divine.video", "/feed/global.xml"),
            ("api.example.com", "/feed/global.xml"),
        ] {
            let policy = api_cache_policy(host, "GET", path, false, false);

            assert!(!honors_origin_stale_if_error(
                host, "GET", path, false, false, policy,
            ));
        }
    }

    #[test]
    fn api_path_decoder_preserves_opaque_segments() {
        assert_eq!(
            percent_decode_path("/labels/100%/caf%C3%A9"),
            "/labels/100%/café"
        );
        assert_eq!(percent_decode_path("/labels/%FF"), "/labels/�");
    }

    #[test]
    fn strict_view_decodes_the_same_query_values_as_the_origin() {
        for (query, strict) in [
            ("", false),
            ("moderation_profile=default", false),
            ("moderation_profile=strict", true),
            ("view=tv", true),
            ("label=anything&%6doderation_profile=%73trict", true),
            ("search=moderation_profile%3Dstrict", false),
            ("view=tv+extra", false),
        ] {
            let url =
                Url::parse(&format!("https://api.divine.video/api/v2/videos?{query}")).unwrap();
            assert_eq!(
                tv_request(url.path(), &url),
                strict.then_some(TvRequest::Strict),
                "{query}"
            );
        }
    }

    #[test]
    fn strict_tv_gate_applies_to_supported_content_paths() {
        for path in [
            "/api/videos",
            "/api/v2/videos",
            "/api/search",
            "/api/v2/search",
            "/api/videos/event/comments",
            "/api/v2/videos/event/comments",
            "/api/users/author/feed",
            "/api/users/author/recommendations",
            "/api/v2/lists",
            "/api/lists/author/tag/items",
            "/api/v2/lists/author/tag/items",
            "/api/featured-tabs",
            "/api/featured-tabs/tab/videos",
        ] {
            let url = Url::parse(&format!(
                "https://api.divine.video{path}?view=tv&moderation_profile=strict"
            ))
            .unwrap();
            assert_eq!(tv_request(path, &url), Some(TvRequest::Strict), "{path}");
        }
        for path in [
            "/api/categories",
            "/api/hashtags",
            "/api/users/author/events/3",
            "/api/v2/search/lists",
            "/api/v2/lists/discover",
            "/api/videos/event",
        ] {
            let url = Url::parse(&format!(
                "https://api.divine.video{path}?view=tv&moderation_profile=strict"
            ))
            .unwrap();
            assert_eq!(tv_request(path, &url), None, "{path}");
        }
    }

    #[test]
    fn strict_only_routes_reject_tv_view() {
        for path in [
            "/api/search",
            "/api/v2/search",
            "/api/featured-tabs",
            "/api/v2/lists",
            "/api/videos/event/comments",
            "/api/v2/videos/event/comments",
        ] {
            let url = Url::parse(&format!("https://api.divine.video{path}?view=tv")).unwrap();
            assert_eq!(
                tv_request(path, &url),
                Some(TvRequest::UnsupportedView),
                "{path}"
            );
        }
    }

    #[test]
    fn public_cache_urls_drop_only_tracking_params_before_both_key_builders() {
        let tracking =
            "utm_source=x&UTM_medium=y&utm_campaign&utm_term=&utm_content=a&fbclid=1&gclid=2";
        let params = "q=a%20b+c%2F%26utm_source%3Dx&tag=a&tag=b&view=tv&limit=5&cursor=+%3D&flag&empty=&moderation_profile=strict&utm_other=1&myfbclid=1&gclid_extra=2&raw=%FF";
        for (host, backend, path) in [
            (CANONICAL_API_HOST, FUNNELCAKE_API_BACKEND, "/api/videos"),
            ("divine.video", MAIN_BACKEND, "/discovery"),
            ("dvines.org", MAIN_BACKEND, "/"),
        ] {
            let base = format!("https://{host}{path}");
            for (query, expected) in [
                (tracking.to_string(), ""),
                (format!("{tracking}&{params}&utm_source=again"), params),
                ("a=1&%75tm_source=test&b=2".to_string(), "a=1&b=2"),
                (params.to_string(), params),
            ] {
                let mut url = Url::parse(&format!("{base}?{query}")).unwrap();
                let mut clean = Url::parse(&base).unwrap();
                clean.set_query((!expected.is_empty()).then_some(expected));
                strip_cache_tracking(&mut url, host, backend);
                assert_eq!(url, clean);
                assert_eq!(
                    shared_backend_cache_key(host, backend, &url),
                    shared_backend_cache_key(host, backend, &clean)
                );
                if backend == FUNNELCAKE_API_BACKEND {
                    assert_eq!(
                        strict_tv_cache_key(host, &url),
                        strict_tv_cache_key(host, &clean)
                    );
                }
            }
        }
    }

    #[test]
    fn only_public_recommendations_drop_tracking() {
        let base = format!(
            "https://api.divine.video/api/users/{}/recommendations",
            "a".repeat(64)
        );
        for (query, expected) in [
            ("utm_source=x", "utm_source=x"),
            ("seed=1&utm_source=x", "seed=1&utm_source=x"),
            (
                "view=tv&%73eed=1&utm_source=x",
                "view=tv&%73eed=1&utm_source=x",
            ),
            ("view=tv&utm_source=x", "view=tv"),
            (
                "moderation_profile=strict&gclid=x",
                "moderation_profile=strict",
            ),
        ] {
            let mut url = Url::parse(&format!("{base}?{query}")).unwrap();
            strip_cache_tracking(&mut url, CANONICAL_API_HOST, FUNNELCAKE_API_BACKEND);
            assert_eq!(url.query(), Some(expected));
        }
    }

    #[test]
    fn other_recommendation_routes_preserve_tracking_even_with_a_tv_selector() {
        let id = "a".repeat(64);
        for path in [
            format!("/api/users/{id}/recommendations/sounds"),
            format!("/api/experimental/users/{id}/cold-start-recommendations"),
            format!("/api/videos/{id}/%72ecommendations"),
            "/api/v2/videos/classics/recommendations".to_string(),
        ] {
            for query in ["limit=5&utm_source=x", "view=tv&utm_source=x"] {
                let mut url =
                    Url::parse(&format!("https://api.divine.video{path}?{query}")).unwrap();
                strip_cache_tracking(&mut url, CANONICAL_API_HOST, FUNNELCAKE_API_BACKEND);
                assert_eq!(url.query(), Some(query), "{path}");
            }
        }
    }

    #[test]
    fn tracking_params_stay_on_unrelated_routes() {
        for (host, backend, path) in [
            ("login.divine.video", MAIN_BACKEND, "/"),
            ("www.dvines.org", MAIN_BACKEND, "/"),
            ("divine.video", MAIN_BACKEND, "/account-portability"),
            ("media.divine.video", BLOSSOM_BACKEND, "/"),
            ("divine.video", SHORTENER_BACKEND, "/l/link"),
            (CANONICAL_API_HOST, FUNNELCAKE_API_BACKEND, "/other"),
        ] {
            let mut url = Url::parse(&format!("https://{host}{path}?utm_source=x")).unwrap();
            strip_cache_tracking(&mut url, host, backend);
            assert_eq!(url.query(), Some("utm_source=x"));
        }
    }

    #[test]
    fn shared_backend_cache_key_isolates_public_hosts_on_the_same_path() {
        let url = Url::parse("https://divine.video/").unwrap();
        let apex = shared_backend_cache_key("divine.video", MAIN_BACKEND, &url);
        // Both requests reach the backend with the same rewritten Host and path.
        let subdomain = shared_backend_cache_key("alice.divine.video", MAIN_BACKEND, &url);
        assert_ne!(apex, subdomain);
        assert_ne!(
            apex,
            shared_backend_cache_key("www.divine.video", MAIN_BACKEND, &url)
        );
        assert_ne!(
            apex,
            shared_backend_cache_key(
                "divine.video",
                MAIN_BACKEND,
                &Url::parse("https://divine.video/?a=1").unwrap()
            )
        );
        assert_ne!(
            apex,
            shared_backend_cache_key(
                "divine.video",
                MAIN_BACKEND,
                &Url::parse("https://divine.video/discovery").unwrap()
            )
        );
        assert_ne!(
            apex,
            shared_backend_cache_key("divine.video", ACTIVITYPUB_BACKEND, &url)
        );
        assert_ne!(
            apex,
            shared_backend_cache_key(
                "divine.video",
                MAIN_BACKEND,
                &Url::parse("http://divine.video/").unwrap()
            )
        );
    }

    #[derive(Default)]
    struct ForwardRecorder {
        url: Option<Url>,
        headers: http::HeaderMap,
        cache_key: Option<[u8; 32]>,
    }

    impl ForwardRecorder {
        fn new(url: &str) -> Self {
            Self {
                url: Some(Url::parse(url).unwrap()),
                ..Self::default()
            }
        }

        fn header(&self, name: &str) -> Option<&str> {
            self.headers.get(name).and_then(|value| value.to_str().ok())
        }
    }

    impl PassthroughHeaderTarget for ForwardRecorder {
        fn header_values(&self, name: HeaderName) -> impl Iterator<Item = &HeaderValue> {
            self.headers.get_all(name).iter()
        }

        fn overwrite_header(&mut self, name: &'static str, value: &str) {
            self.headers
                .insert(name, HeaderValue::from_str(value).unwrap());
        }

        fn remove_header_by_name(&mut self, name: &'static str) {
            self.headers.remove(name);
        }
    }

    impl SharedBackendCacheTarget for ForwardRecorder {
        fn cache_url(&self) -> &Url {
            self.url.as_ref().unwrap()
        }

        fn override_cache_key(&mut self, key: [u8; 32]) {
            self.cache_key = Some(key);
        }
    }

    fn forward_passthrough(public_host: &str, url: &str) -> ForwardRecorder {
        let mut req = ForwardRecorder::new(url);
        let path = req.cache_url().path().to_string();
        let mode = passthrough_cache_mode(public_host, "GET", &path, false, false, MAIN_BACKEND);
        let headers = passthrough_headers(MAIN_BACKEND, public_host, "https");
        forward_to_shared_backend(
            &mut req,
            headers,
            MAIN_BACKEND,
            needs_shared_backend_cache_key(mode, false),
            accept_encoding_policy(mode, MAIN_BACKEND, public_host, "GET", &path),
        );
        req
    }

    #[test]
    fn forwarded_apex_and_profile_requests_do_not_share_a_cache_key() {
        let apex = forward_passthrough("divine.video", "https://divine.video/");
        let mut profile = ForwardRecorder::new("https://alice.divine.video/");
        forward_profile_to_main_backend(
            &mut profile,
            "alice.divine.video",
            "https",
            profile_accept_encoding_policy("GET", false),
        );

        // Same backend Host and path, which Fastly's default key would merge.
        assert_eq!(apex.header("host"), Some(MAIN_BACKEND_HOST));
        assert_eq!(profile.header("host"), Some(MAIN_BACKEND_HOST));
        assert_eq!(
            profile.header("x-original-host"),
            Some("alice.divine.video")
        );
        // The same step also sets the trusted headers for both routes.
        for req in [&apex, &profile] {
            assert_eq!(req.header("x-forwarded-proto"), Some("https"));
            assert_eq!(req.header(CLIENT_CLASS_HEADER), Some("browser"));
        }
        let apex_key = apex.cache_key.expect("apex passthrough is cacheable");
        let profile_key = profile.cache_key.expect("profile forward sets a key");
        assert_ne!(apex_key, profile_key);
        assert_eq!(
            profile_key,
            shared_backend_cache_key("alice.divine.video", MAIN_BACKEND, profile.cache_url())
        );
    }

    #[test]
    fn forwarded_passthrough_hosts_on_the_same_path_get_distinct_cache_keys() {
        let apex = forward_passthrough("divine.video", "https://divine.video/");
        let alternate = forward_passthrough("dvines.org", "https://dvines.org/");
        assert_eq!(apex.header("host"), alternate.header("host"));
        assert_ne!(apex.cache_key.unwrap(), alternate.cache_key.unwrap());
    }

    #[test]
    fn shared_backend_cache_key_applies_only_to_cacheable_non_strict_sends() {
        let cacheable = PassthroughCacheMode::Cacheable {
            fallback_ttl_secs: None,
            honors_origin_stale_if_error: false,
        };
        assert!(needs_shared_backend_cache_key(cacheable, false));
        assert!(!needs_shared_backend_cache_key(cacheable, true));
        assert!(!needs_shared_backend_cache_key(
            PassthroughCacheMode::Pass,
            false
        ));

        let pass = forward_passthrough(
            "divine.video",
            "https://divine.video/.well-known/nostr.json",
        );
        assert_eq!(pass.header("host"), Some(MAIN_BACKEND_HOST));
        assert_eq!(pass.cache_key, None);
    }

    #[test]
    fn shared_backend_cache_key_ignores_host_spelling_and_url_authority() {
        let url = Url::parse("https://divine.video/").unwrap();
        let apex = shared_backend_cache_key("divine.video", MAIN_BACKEND, &url);
        for spelling in ["DIVINE.VIDEO", "divine.video:443", "divine.video."] {
            assert_eq!(
                apex,
                shared_backend_cache_key(spelling, MAIN_BACKEND, &url),
                "{spelling}"
            );
        }
        // The public host argument decides the namespace, not the URL authority.
        let backend_url = Url::parse(&format!("https://{MAIN_BACKEND_HOST}/")).unwrap();
        assert_eq!(
            apex,
            shared_backend_cache_key("divine.video", MAIN_BACKEND, &backend_url)
        );
    }

    #[test]
    fn normalized_public_host_keeps_non_port_suffixes() {
        assert_eq!(
            normalized_public_host("Alice.Divine.Video:8443"),
            "alice.divine.video"
        );
        assert_eq!(normalized_public_host("[::1]"), "[::1]");
        assert_eq!(normalized_public_host("[::1]:8080"), "[::1]");
        assert_eq!(normalized_public_host(""), "");
    }

    #[test]
    fn strict_cache_key_preserves_the_full_url_and_authority() {
        let url = Url::parse("https://api.divine.video/api/v2/videos?view=tv&limit=12").unwrap();
        let different_query =
            Url::parse("https://api.divine.video/api/v2/videos?view=tv&limit=13").unwrap();
        let key = strict_tv_cache_key("api.divine.video", &url);
        assert_eq!(key.len(), 32);
        assert_eq!(key, strict_tv_cache_key("API.DIVINE.VIDEO", &url));
        assert_ne!(
            key,
            strict_tv_cache_key("api.divine.video", &different_query)
        );
        assert_ne!(key, strict_tv_cache_key("api.dvines.org", &url));
    }

    #[test]
    fn strict_tv_passes_recommendations_with_caller_context() {
        for input in [
            "followed_hashtags=dogs",
            "preferred_languages=en",
            "%73eed=1",
        ] {
            let url = Url::parse(&format!(
                "https://api.divine.video/api/users/author/recommendations?view=tv&{input}"
            ))
            .unwrap();
            assert!(
                strict_tv_uses_caller_context(url.path(), &url, false),
                "{input}"
            );
        }
        for url in [
            "https://api.divine.video/api/users/author/recommendations?view=tv&limit=20",
            "https://api.divine.video/api/v2/videos?view=tv&seed=1",
        ] {
            let url = Url::parse(url).unwrap();
            assert!(
                !strict_tv_uses_caller_context(url.path(), &url, false),
                "{url}"
            );
        }
        let url = Url::parse("https://api.divine.video/api/v2/videos?view=tv").unwrap();
        assert!(strict_tv_uses_caller_context(url.path(), &url, true));
    }

    #[test]
    fn strict_tv_success_requires_current_origin_policy() {
        assert!(!strict_tv_response_allowed(StatusCode::OK, None));
        assert!(!strict_tv_response_allowed(
            StatusCode::OK,
            Some("strict-v0")
        ));
        assert!(strict_tv_response_allowed(
            StatusCode::OK,
            Some("strict-v1")
        ));
        assert!(!strict_tv_response_allowed(
            StatusCode::FOUND,
            Some("strict-v1")
        ));
        assert!(strict_tv_response_allowed(StatusCode::NOT_FOUND, None));
        assert!(strict_tv_response_allowed(
            StatusCode::SERVICE_UNAVAILABLE,
            None
        ));
    }

    #[test]
    fn strict_tv_cache_rejects_an_exhausted_lease() {
        let lease = Some(Duration::from_secs(1));
        assert!(!strict_tv_lease_expired(lease, Duration::from_millis(999)));
        assert!(strict_tv_lease_expired(lease, Duration::from_secs(1)));
        assert!(strict_tv_lease_expired(lease, Duration::from_secs(2)));
        assert!(!strict_tv_lease_expired(None, Duration::from_secs(2)));

        // Unleased 2xx responses reject nonzero or malformed Age; non-2xx pass through.
        assert!(!strict_tv_unleased_success_age_rejected(
            StatusCode::OK,
            None,
            Duration::ZERO,
            true
        ));
        assert!(strict_tv_unleased_success_age_rejected(
            StatusCode::OK,
            None,
            Duration::from_secs(1),
            false
        ));
        assert!(strict_tv_unleased_success_age_rejected(
            StatusCode::OK,
            None,
            Duration::ZERO,
            false
        ));
        assert!(!strict_tv_unleased_success_age_rejected(
            StatusCode::NOT_FOUND,
            None,
            Duration::from_secs(60),
            false
        ));
    }

    #[test]
    fn strict_tv_cache_lease_requires_an_explicit_success_ttl() {
        assert_eq!(
            strict_tv_cache_lease(StatusCode::OK, Some("max-age=15")),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            strict_tv_cache_lease(StatusCode::OK, Some("max-age=120, stale-if-error=86400")),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            strict_tv_cache_lease(StatusCode::OK, Some("no-store, max-age=30")),
            None
        );
        assert_eq!(strict_tv_cache_lease(StatusCode::OK, None), None);
        assert_eq!(
            strict_tv_cache_lease(StatusCode::OK, Some("max-age=0")),
            None
        );
        assert_eq!(
            strict_tv_cache_lease(StatusCode::SERVICE_UNAVAILABLE, Some("max-age=30")),
            None
        );
    }

    #[test]
    fn strict_tv_normalizes_encoded_duplicate_slash_and_dot_paths() {
        for (raw_path, expected) in [
            ("/api//v2/videos", Some(TvRequest::Strict)),
            ("/api/v2/%76ideos", Some(TvRequest::Strict)),
            ("/api/v2%2Fvideos", Some(TvRequest::Strict)),
            ("/api/v2/./videos/", Some(TvRequest::Strict)),
            ("/api/v2/other/../videos", Some(TvRequest::Strict)),
            (
                "/api/v2/lists/author/my%2Flist/items",
                Some(TvRequest::Strict),
            ),
            ("/api/lists/author/my%2Flist/items", Some(TvRequest::Strict)),
            ("/api/v2/%6cists", Some(TvRequest::UnsupportedView)),
            ("/api//v2/lists", Some(TvRequest::UnsupportedView)),
            ("/api/v2/foo/../lists", Some(TvRequest::UnsupportedView)),
        ] {
            let url = Url::parse(&format!("https://api.divine.video{raw_path}?view=tv")).unwrap();
            assert_eq!(tv_request(raw_path, &url), expected, "{raw_path}");
        }

        for raw_path in [
            "/api/users/author//recommendations",
            "/api/users/author/re%63ommendations",
            "/api/users/author/./recommendations/",
            "//api/users/author/recommendations",
            "/%61pi/users/author/recommendations",
        ] {
            let url = Url::parse(&format!(
                "https://api.divine.video{raw_path}?view=tv&seed=1"
            ))
            .unwrap();
            assert!(
                strict_tv_uses_caller_context(raw_path, &url, false),
                "{raw_path}"
            );
            assert_eq!(
                strict_tv_cache_mode(
                    "api.divine.video",
                    "GET",
                    raw_path,
                    &url,
                    false,
                    false,
                    false,
                    FUNNELCAKE_API_BACKEND,
                ),
                PassthroughCacheMode::Pass,
                "{raw_path}"
            );
        }

        for raw_path in ["//api/v2/videos", "/%61pi/v2/videos"] {
            let url = Url::parse(&format!("https://api.divine.video{raw_path}?view=tv")).unwrap();
            assert_eq!(tv_request(raw_path, &url), Some(TvRequest::Strict));
            assert_eq!(
                strict_tv_cache_mode(
                    "api.divine.video",
                    "GET",
                    raw_path,
                    &url,
                    true,
                    false,
                    false,
                    FUNNELCAKE_API_BACKEND,
                ),
                PassthroughCacheMode::Pass,
                "auth {raw_path}"
            );
            assert_eq!(
                strict_tv_cache_mode(
                    "api.divine.video",
                    "GET",
                    raw_path,
                    &url,
                    false,
                    true,
                    false,
                    FUNNELCAKE_API_BACKEND,
                ),
                PassthroughCacheMode::Pass,
                "pubkey {raw_path}"
            );
        }
    }

    #[test]
    fn strict_tv_pass_only_allows_zero_age() {
        for age in ["0", "00"] {
            assert!(strict_tv_pass_age_allowed(&age.parse().unwrap()));
        }
        for age in ["", "1", "0, 0", "invalid", "99999999999999999999"] {
            assert!(!strict_tv_pass_age_allowed(&age.parse().unwrap()));
        }
    }

    #[test]
    fn test_candidate_cache_action_serves_stale_for_eligible_server_errors() {
        assert_eq!(
            candidate_cache_action(true, true, true, false, Duration::ZERO, None),
            CandidateCacheAction::ServeStale
        );
    }

    #[test]
    fn test_candidate_cache_action_preserves_server_errors_without_eligible_stale() {
        assert_eq!(
            candidate_cache_action(true, true, false, false, Duration::ZERO, None),
            CandidateCacheAction::PreserveOrigin
        );
        assert_eq!(
            candidate_cache_action(false, true, true, false, Duration::ZERO, None),
            CandidateCacheAction::PreserveOrigin
        );
    }

    #[test]
    fn test_candidate_cache_action_preserves_api_server_errors_without_stale() {
        assert_eq!(
            candidate_cache_action(true, true, false, false, Duration::ZERO, Some(30)),
            CandidateCacheAction::PreserveOrigin
        );
    }

    #[test]
    fn test_candidate_cache_action_preserves_explicit_zero_surrogate_ttl() {
        assert_eq!(
            candidate_cache_action(true, false, false, true, Duration::ZERO, Some(30)),
            CandidateCacheAction::PreserveOrigin
        );
    }

    #[test]
    fn test_candidate_cache_action_uses_fallback_only_for_zero_effective_ttl() {
        assert_eq!(
            candidate_cache_action(false, false, false, false, Duration::ZERO, Some(30)),
            CandidateCacheAction::SetFallbackTtl(Duration::from_secs(30))
        );
        assert_eq!(
            candidate_cache_action(
                false,
                false,
                false,
                false,
                Duration::from_secs(120),
                Some(30),
            ),
            CandidateCacheAction::PreserveOrigin
        );
        assert_eq!(
            candidate_cache_action(false, false, false, false, Duration::ZERO, None),
            CandidateCacheAction::PreserveOrigin
        );
    }

    /// Normalizing a `pass` request would rewrite what the client receives
    /// without collapsing any cache key, since pass requests are never
    /// stored. The rewrite only earns its correctness cost where it buys a
    /// cache hit.
    #[test]
    fn test_accept_encoding_policy_selects_cacheable_api_and_main_requests() {
        assert_eq!(
            accept_encoding_policy(
                PassthroughCacheMode::Cacheable {
                    fallback_ttl_secs: Some(30),
                    honors_origin_stale_if_error: false,
                },
                FUNNELCAKE_API_BACKEND,
                "api.divine.video",
                "GET",
                "/api/videos"
            ),
            Some(AcceptEncodingPolicy::PreferSingle)
        );
        assert_eq!(
            accept_encoding_policy(
                PassthroughCacheMode::Pass,
                FUNNELCAKE_API_BACKEND,
                "api.divine.video",
                "GET",
                "/api/videos"
            ),
            None
        );
        for (host, method, path) in [
            ("divine.video", "GET", "/"),
            ("divine.video", "HEAD", "/video/abc"),
            ("www.divine.video", "GET", "/"),
            ("divine.video", "GET", "/assets/index-abc.js"),
        ] {
            assert_eq!(
                accept_encoding_policy(
                    PassthroughCacheMode::Cacheable {
                        fallback_ttl_secs: None,
                        honors_origin_stale_if_error: false,
                    },
                    MAIN_BACKEND,
                    host,
                    method,
                    path
                ),
                Some(AcceptEncodingPolicy::PreserveBrAndGzip),
                "{method} {host}{path} should normalize Accept-Encoding for MAIN_BACKEND"
            );
        }
        for (cache_mode, method, path) in [
            (
                PassthroughCacheMode::Pass,
                "GET",
                "/.well-known/assetlinks.json",
            ),
            (PassthroughCacheMode::Pass, "POST", "/api/report"),
            (
                PassthroughCacheMode::Cacheable {
                    fallback_ttl_secs: None,
                    honors_origin_stale_if_error: false,
                },
                "POST",
                "/submit",
            ),
            (
                PassthroughCacheMode::Cacheable {
                    fallback_ttl_secs: None,
                    honors_origin_stale_if_error: false,
                },
                "OPTIONS",
                "/",
            ),
        ] {
            assert_eq!(
                accept_encoding_policy(cache_mode, MAIN_BACKEND, "divine.video", method, path),
                None,
                "{method} {path} should not normalize Accept-Encoding"
            );
        }
        assert_eq!(
            accept_encoding_policy(
                PassthroughCacheMode::Cacheable {
                    fallback_ttl_secs: None,
                    honors_origin_stale_if_error: false,
                },
                FUNNELCAKE_API_BACKEND,
                "relay.divine.video",
                "GET",
                "/api/videos"
            ),
            None
        );
        assert_eq!(
            accept_encoding_policy(
                PassthroughCacheMode::Cacheable {
                    fallback_ttl_secs: None,
                    honors_origin_stale_if_error: false,
                },
                FUNNELCAKE_API_BACKEND,
                "api.divine.video",
                "GET",
                "/feed/global.xml"
            ),
            None
        );
    }

    #[test]
    fn test_profile_accept_encoding_normalization_only_applies_to_cacheable_reads() {
        for method in ["GET", "HEAD", "get"] {
            assert_eq!(
                profile_accept_encoding_policy(method, false),
                Some(AcceptEncodingPolicy::PreserveBrAndGzip)
            );
        }
        assert_eq!(profile_accept_encoding_policy("GET", true), None);
        assert_eq!(profile_accept_encoding_policy("POST", false), None);
        assert_eq!(profile_accept_encoding_policy("OPTIONS", false), None);
    }

    #[test]
    fn test_normalize_main_accept_encoding_preserves_br_and_gzip_together() {
        for header in [
            "gzip, deflate, br, zstd",
            "gzip, deflate, br",
            "br, gzip",
            "gzip, br",
            "x-gzip, br",
            "BR, GZIP, deflate",
            "*",
        ] {
            assert_eq!(
                normalized_main_accept_encoding(header),
                Some("br, gzip"),
                "header {header} should collapse to 'br, gzip' for MAIN_BACKEND"
            );
        }
        for header in ["br", "BR", "gzip;q=0, br", "gzip;q=0, *"] {
            assert_eq!(
                normalized_main_accept_encoding(header),
                Some("br"),
                "header {header} should collapse to 'br'"
            );
        }
        for header in [
            "gzip",
            "x-gzip",
            "gzip, deflate",
            "deflate, gzip",
            "gzip;q=1.0",
            "br;q=0, gzip",
            "br;q=0, *",
            "*;q=0, gzip",
        ] {
            assert_eq!(
                normalized_main_accept_encoding(header),
                Some("gzip"),
                "header {header} should collapse to 'gzip'"
            );
        }
        for header in [
            "identity",
            "deflate",
            "zstd",
            "",
            "br;q=0, gzip;q=0",
            "br;q=0, gzip;q=0, *",
        ] {
            assert_eq!(
                normalized_main_accept_encoding(header),
                None,
                "header {header} should drop Accept-Encoding"
            );
        }
    }

    #[test]
    fn test_web_encoding_preserves_preference_with_both_codings_available() {
        assert_eq!(
            normalized_main_accept_encoding("x-gzip;q=0.9, br;q=0.1"),
            Some("gzip, br;q=0.5")
        );
        assert_eq!(
            normalized_main_accept_encoding("br, *;q=0.4"),
            Some("br, gzip;q=0.5")
        );
        assert_eq!(
            normalized_main_accept_encoding("gzip;q=0.8, br;q=0.8"),
            Some("br, gzip")
        );
        assert_eq!(normalized_accept_encoding("gzip, br;q=0.1"), Some("br"));
    }

    #[test]
    fn test_normalize_accept_encoding_prefers_brotli() {
        assert_eq!(
            normalized_accept_encoding("gzip, deflate, br, zstd"),
            Some("br")
        );
        assert_eq!(normalized_accept_encoding("br"), Some("br"));
    }

    #[test]
    fn test_normalize_accept_encoding_collapses_gzip_variants() {
        for header in ["gzip", "gzip, deflate", "deflate, gzip", "gzip;q=1.0"] {
            assert_eq!(
                normalized_accept_encoding(header),
                Some("gzip"),
                "header {header} should collapse to gzip"
            );
        }
    }

    #[test]
    fn test_normalize_accept_encoding_drops_unusable_encodings() {
        for header in ["identity", "deflate", "", "zstd"] {
            assert_eq!(
                normalized_accept_encoding(header),
                None,
                "header {header} advertises nothing we serve"
            );
        }
    }

    /// The VCL draft matched substrings, so `br;q=0` — an explicit refusal —
    /// would have been normalized to `br` and served brotli the client said
    /// it did not want.
    #[test]
    fn test_normalize_accept_encoding_honours_zero_quality() {
        assert_eq!(normalized_accept_encoding("br;q=0, gzip"), Some("gzip"));
        assert_eq!(normalized_accept_encoding("br;Q=0, gzip"), Some("gzip"));
        assert_eq!(
            normalized_accept_encoding("br ; q = 0 , gzip"),
            Some("gzip")
        );
        assert_eq!(normalized_accept_encoding("br;q=0.0, gzip"), Some("gzip"));
        assert_eq!(normalized_accept_encoding("gzip;q=0, br"), Some("br"));
        assert_eq!(normalized_accept_encoding("br;q=0, gzip;q=0"), None);
    }

    #[test]
    fn test_normalize_accept_encoding_honours_wildcard() {
        assert_eq!(normalized_accept_encoding("*"), Some("br"));
        assert_eq!(normalized_accept_encoding("gzip;q=0, *"), Some("br"));
        assert_eq!(normalized_accept_encoding("br;q=0, *"), Some("gzip"));
        assert_eq!(normalized_accept_encoding("br;q=0, gzip;q=0, *"), None);
        assert_eq!(normalized_accept_encoding("*;q=0, gzip"), Some("gzip"));
    }

    #[test]
    fn test_normalize_accept_encoding_ignores_case_and_whitespace() {
        assert_eq!(
            normalized_accept_encoding("  GZIP , Deflate "),
            Some("gzip")
        );
        assert_eq!(normalized_accept_encoding("BR"), Some("br"));
    }

    #[test]
    fn test_passthrough_headers_preserve_original_api_host_for_funnelcake_backend() {
        let headers = passthrough_headers(FUNNELCAKE_API_BACKEND, "api.divine.video", "https");

        assert_eq!(headers.backend_host, FUNNELCAKE_BACKEND_HOST);
        assert_eq!(headers.original_host, "api.divine.video");
        assert_eq!(headers.forwarded_host, "api.divine.video");
        assert_eq!(headers.forwarded_proto, "https");
    }

    #[test]
    fn test_passthrough_headers_preserve_original_api_host_for_mobile_backend() {
        let headers = passthrough_headers(MOBILE_API_BACKEND, "api.divine.video", "https");

        assert_eq!(headers.backend_host, MOBILE_API_BACKEND_HOST);
        assert_eq!(headers.original_host, "api.divine.video");
        assert_eq!(headers.forwarded_host, "api.divine.video");
        assert_eq!(headers.forwarded_proto, "https");
    }

    #[test]
    fn test_apply_passthrough_headers_overwrites_spoofed_original_host() {
        let mut req = http::Request::builder()
            .uri("https://api.divine.video/api/videos")
            .header(header::HOST, "api.divine.video")
            .header("X-Original-Host", "spoofed.example")
            .header("X-Original-Host", "another-spoofed.example")
            .body(())
            .unwrap();
        let incoming_host = req
            .headers()
            .get(header::HOST)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let headers = passthrough_headers(FUNNELCAKE_API_BACKEND, &incoming_host, "https");

        apply_passthrough_headers(&mut req, headers);

        let original_hosts: Vec<_> = req
            .headers()
            .get_all("X-Original-Host")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(original_hosts, vec!["api.divine.video"]);
        assert_eq!(
            req.headers().get(header::HOST).unwrap(),
            FUNNELCAKE_BACKEND_HOST
        );
        assert_eq!(
            req.headers().get("X-Forwarded-Host").unwrap(),
            "api.divine.video"
        );
        assert_eq!(req.headers().get("X-Forwarded-Proto").unwrap(), "https");
    }

    #[test]
    fn test_passthrough_headers_pass_through_http_scheme() {
        let headers = passthrough_headers(FUNNELCAKE_API_BACKEND, "api.divine.video", "http");

        assert_eq!(headers.forwarded_proto, "http");
    }

    #[test]
    fn test_api_cache_policy_skips_post_publish_on_api_host() {
        let policy = api_cache_policy("api.divine.video", "POST", "/api/events", false, false);

        assert!(!policy.cacheable);
        assert_eq!(policy.fallback_ttl_secs, None);
    }

    #[test]
    fn test_should_bypass_cache_for_public_well_known_paths() {
        assert!(should_bypass_cache(
            "divine.video",
            "/.well-known/apple-app-site-association"
        ));
        assert!(should_bypass_cache(
            "dvines.org",
            "/.well-known/assetlinks.json"
        ));
        assert!(should_bypass_cache(
            "divine.video:443",
            "/.well-known/apple-app-site-association"
        ));
        assert!(should_bypass_cache(
            "www.divine.video",
            "/.well-known/assetlinks.json"
        ));
        assert!(should_bypass_cache(
            "api.divine.video",
            "/.well-known/assetlinks.json"
        ));
        assert!(should_bypass_cache(
            "login.divine.video",
            "/.well-known/assetlinks.json"
        ));
    }

    #[test]
    fn test_should_not_bypass_cache_for_username_unknown_or_multi_level_hosts() {
        assert!(!should_bypass_cache(
            "alice.divine.video",
            "/.well-known/nostr.json"
        ));
        assert!(!should_bypass_cache(
            "foo.bar.divine.video",
            "/.well-known/assetlinks.json"
        ));
        assert!(!should_bypass_cache(
            "example.com",
            "/.well-known/assetlinks.json"
        ));
    }

    #[test]
    fn test_should_not_bypass_cache_for_non_well_known_paths() {
        assert!(!should_bypass_cache("divine.video", "/api/search"));
    }

    #[test]
    fn test_is_public_divine_host_excludes_unknown_domains() {
        assert!(is_public_divine_host("divine.video"));
        assert!(is_public_divine_host("www.divine.video"));
        assert!(!is_public_divine_host("example.com"));
        assert!(!is_public_divine_host("foo.example.com"));
    }

    fn should_block_scraper(method: &str, path: &str, user_agent: Option<&str>) -> bool {
        should_block_scraper_for_host("divine.video", method, path, user_agent)
    }

    #[test]
    fn scraper_exemptions_do_not_send_profile_paths_to_username_routing() {
        for (path, ua) in [
            ("/robots.txt", "GPTBot/1.2"),
            ("/ap/users/alice", "GPTBot/1.2"),
            ("/nodeinfo/2.0", "GPTBot/1.2"),
            ("/llms.txt", "ChatGPT-User/1.0"),
        ] {
            assert!(should_block_scraper_for_host(
                "alice.divine.video",
                "GET",
                path,
                Some(ua),
            ));
            assert!(!should_block_scraper("GET", path, Some(ua)));
            assert!(!should_block_scraper_for_host(
                "alice.divine.video",
                "GET",
                path,
                Some("Googlebot/2.1"),
            ));
        }
        assert!(!should_block_scraper_for_host(
            "alice.divine.video",
            "GET",
            "/.well-known/nostr.json",
            Some("GPTBot/1.2"),
        ));
        assert!(should_block_scraper(
            "GET",
            "/llms.txt",
            Some("GPTBot/1.2 ChatGPT-User/1.0"),
        ));
    }

    #[test]
    fn reflectionbot_is_blocked_on_web_and_api_without_blocking_browsers_or_internal_calls() {
        for (host, path) in [
            ("divine.video", "/discovery"),
            ("dvines.org", "/"),
            ("api.divine.video", "/api/videos"),
        ] {
            let blocked = |ua| should_block_scraper_for_host(host, "GET", path, ua);
            for ua in ["Reflectionbot/1.0", "Mozilla/5.0 (preREfLeCtiOnBOTpost)"] {
                assert!(blocked(Some(ua)), "{host} {ua}");
            }
            for ua in [Some("Mozilla/5.0 Chrome/159"), Some("-"), Some(""), None] {
                assert!(!blocked(ua), "{host} {ua:?}");
            }
        }
        assert!(!should_block_scraper(
            "GET",
            "/robots.txt",
            Some("Reflectionbot")
        ));
        assert!(!should_block_scraper("OPTIONS", "/", Some("Reflectionbot")));
    }

    #[test]
    fn test_should_block_known_ai_and_seo_scrapers() {
        for ua in [
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)",
            "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
            "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 Bytespider",
            "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
            "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
            "Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)",
            "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
            "FacebookBot",
            "Mozilla/5.0 (compatible; GoogleOther)",
            "GoogleOther-Image/1.0",
            "GoogleOther-Video/1.0",
            "CCBot/2.0 (https://commoncrawl.org/faq/)",
            "Mozilla/5.0 (compatible; PetalBot;+https://webmaster.petalsearch.com/site/petalbot)",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Applebot-Extended",
            "Scrapy/2.11.0 (+https://scrapy.org)",
            "Mozilla/5.0 (compatible; YouBot/1.0; +https://about.you.com/youbot/)",
            "cohere-ai",
            "cohere-training-data-crawler",
            "Mozilla/5.0 (compatible; AI2Bot/1.0; +https://allenai.org/crawler)",
            "Ai2Bot-Dolma/1.0",
            "Timpibot/0.8 (+http://www.timpi.io)",
            "Omgilibot/0.4 +http://omgili.com",
            "Webzio-Extended/1.0",
            "DeepSeekBot/1.0",
            "PanguBot/1.0",
        ] {
            assert!(
                should_block_scraper("GET", "/t/halo3", Some(ua)),
                "expected scraper UA to be blocked: {ua}"
            );
            assert!(
                should_block_scraper("GET", "/api/videos/123", Some(ua)),
                "expected scraper UA to be blocked on API: {ua}"
            );
            assert!(
                should_block_scraper("GET", "/llms.txt", Some(ua)),
                "expected training/SEO scraper UA to be blocked on /llms.txt: {ua}"
            );
        }
    }

    #[test]
    fn test_assistant_guide_only_bots_can_fetch_llms_txt_only() {
        for ua in [
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0)",
            "OAI-SearchBot/1.0 (+https://openai.com/searchbot)",
            "Claude-Web/1.0",
            "Claude-User/1.0 (+Claude-User@anthropic.com)",
            "Claude-SearchBot/1.0 (+Claude-SearchBot@anthropic.com)",
            "meta-externalfetcher/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0)",
        ] {
            assert!(
                !should_block_scraper("GET", "/llms.txt", Some(ua)),
                "expected assistant UA to be allowed on GET /llms.txt: {ua}"
            );
            assert!(
                !should_block_scraper("HEAD", "/llms.txt", Some(ua)),
                "expected assistant UA to be allowed on HEAD /llms.txt: {ua}"
            );
            assert!(
                !should_block_scraper("GET", "/robots.txt", Some(ua)),
                "expected assistant UA to be allowed on /robots.txt: {ua}"
            );
            assert!(
                should_block_scraper("POST", "/llms.txt", Some(ua)),
                "expected assistant UA to be blocked on POST /llms.txt: {ua}"
            );
            assert!(
                should_block_scraper("GET", "/llms.txt/../api/videos", Some(ua)),
                "expected traversal out of /llms.txt to be blocked: {ua}"
            );
            assert!(
                should_block_scraper("GET", "/video/abc", Some(ua)),
                "expected assistant UA to be blocked on catalog route: {ua}"
            );
            assert!(
                should_block_scraper("GET", "/api/videos/123", Some(ua)),
                "expected assistant UA to be blocked on API route: {ua}"
            );
        }
    }

    #[test]
    fn test_should_allow_search_engines_social_previews_and_clients() {
        for ua in [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
            "DuckDuckBot/1.0; (+http://duckduckgo.com/duckduckbot.html)",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1)",
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
            "Twitterbot/1.0",
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
            "TelegramBot (like TwitterBot)",
            "WhatsApp/2.23.20.0",
            "Pinterest/0.2 (+https://www.pinterest.com/bot.html)",
            "Mozilla/5.0 (compatible; Pinterestbot/1.0; +https://www.pinterest.com/bot.html)",
            "ShowYouBot (http://showyou.com/crawler)",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15",
            "Dart/3.5 (dart:io)",
        ] {
            assert!(
                !should_block_scraper("GET", "/video/abc", Some(ua)),
                "expected legitimate UA to be allowed: {ua}"
            );
        }
        assert!(!should_block_scraper("GET", "/video/abc", None));
    }

    #[test]
    fn test_should_exempt_robots_well_known_activitypub_and_options() {
        let scraper = Some("GPTBot/1.2");
        assert!(!should_block_scraper("GET", "/robots.txt", scraper));
        assert!(!should_block_scraper(
            "GET",
            "/.well-known/nostr.json",
            scraper
        ));
        assert!(!should_block_scraper(
            "GET",
            "/.well-known/webfinger",
            scraper
        ));
        assert!(!should_block_scraper("GET", "/ap/users/alice", scraper));
        assert!(!should_block_scraper(
            "GET",
            "/ap/users/alice..bob",
            scraper
        ));
        assert!(!should_block_scraper("GET", "/nodeinfo/2.0", scraper));
        assert!(!should_block_scraper("OPTIONS", "/api/videos", scraper));
        assert!(!should_block_scraper("options", "/api/videos", scraper));
        // Dot-segment traversal must not gain path exemption.
        assert!(should_block_scraper(
            "GET",
            "/.well-known/../api/videos/123",
            scraper
        ));
        assert!(should_block_scraper("HEAD", "/api/videos/123", scraper));
        assert!(should_block_scraper("POST", "/api/videos", scraper));
        assert!(!should_block_scraper("GET", "/video/abc", Some("")));
    }

    #[test]
    fn test_static_public_info_pages_are_exempt_on_owned_web_hosts_only() {
        let scrapers = [
            "GoogleOther",
            "Mozilla/5.0 (compatible; GoogleOther)",
            "GoogleOther-Image/1.0",
            "GoogleOther-Video/1.0",
            "GPTBot/1.2",
            "ChatGPT-User/1.0",
            "Claude-Web/1.0",
            "PerplexityBot/1.0",
        ];
        for host in [
            "divine.video",
            "DIVINE.VIDEO",
            "divine.video:443",
            "www.divine.video",
            "WWW.DIVINE.VIDEO",
            "dvines.org",
            "www.dvines.org",
        ] {
            // Listed independently of STATIC_PUBLIC_INFO_PATHS so dropping a page
            // from the allowlist fails this test.
            for page in [
                "/safety",
                "/terms",
                "/privacy",
                "/dmca",
                "/delete-account",
                "/about",
                "/press",
                "/news",
                "/media-resources",
                "/news/vine-revisited",
                "/faq",
                "/services",
                "/support",
                "/authenticity",
                "/human-created",
                "/proofmode",
                "/open-source",
                "/kids",
                "/age-review",
                "/download",
                "/exit",
                "/account-portability",
                "/get-embed",
                "/merch",
                "/supporters",
                "/family",
                "/family/talking-to-your-teen",
                "/family/media-plan",
                "/family/when-something-goes-wrong",
                "/family/safety-tools",
            ] {
                for path in [page.to_string(), format!("{page}/")] {
                    for ua in scrapers {
                        assert!(
                            !should_block_scraper_for_host(host, "GET", &path, Some(ua)),
                            "expected {ua} to load {host}{path}"
                        );
                    }
                }
            }
        }

        for ua in scrapers {
            for path in [
                "/t/halo3",
                "/video/abc",
                "/feed",
                "/discovery",
                "/trending",
                "/popular",
                "/leaderboard",
                "/hashtags",
                "/api/videos/123",
                "/safety/../api/videos/123",
                "/safety/extra",
                "/safety//",
                "/safetyx",
                "/about/extra",
                "/family/other",
                "/exit/start",
                "/terms.json",
                "/",
            ] {
                assert!(
                    should_block_scraper("GET", path, Some(ua)),
                    "expected {ua} to stay blocked on {path}"
                );
            }
            for host in ["alice.divine.video", "api.divine.video", "example.com"] {
                for path in ["/safety", "/about", "/faq"] {
                    assert!(
                        should_block_scraper_for_host(host, "GET", path, Some(ua)),
                        "expected {ua} to stay blocked on {host}{path}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_blocked_scraper_tokens_are_lowercase_and_response_is_not_shared_cached() {
        let mut seen = HashSet::new();
        for token in BLOCKED_SCRAPER_USER_AGENTS {
            assert_eq!(
                *token,
                token.to_ascii_lowercase(),
                "BLOCKED_SCRAPER_USER_AGENTS token must be lowercase ASCII: {token}"
            );
            assert!(
                seen.insert(*token),
                "duplicate crawler token across lists: {token}"
            );
            assert!(
                is_blocked_scraper_user_agent(token),
                "token should match itself: {token}"
            );
            assert!(
                !is_assistant_guide_only_user_agent(token),
                "blocked scraper token must not overlap assistant list: {token}"
            );
        }
        for token in ASSISTANT_GUIDE_ONLY_USER_AGENTS {
            assert_eq!(
                *token,
                token.to_ascii_lowercase(),
                "ASSISTANT_GUIDE_ONLY_USER_AGENTS token must be lowercase ASCII: {token}"
            );
            assert!(
                seen.insert(*token),
                "duplicate crawler token across lists: {token}"
            );
            assert!(
                is_assistant_guide_only_user_agent(token),
                "assistant token should match itself: {token}"
            );
            assert!(
                !is_blocked_scraper_user_agent(token),
                "assistant token must not overlap blocked scraper list: {token}"
            );
        }
        assert_eq!(BLOCKED_SCRAPER_CACHE_CONTROL, "private, no-store");
    }

    #[test]
    fn test_classify_client_class_browsers_apps_and_missing_ua() {
        for ua in [
            None,
            Some(""),
            Some("Mozilla/5.0 Mobile Safari/537.36 [Pinterest/Android]"),
            Some("Mozilla/5.0 Mobile Safari/604.1 [Pinterest/iOS]"),
            Some(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            ),
            Some(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
            ),
            Some("Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"),
            Some(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
            ),
            Some(
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
            ),
            Some("curl/8.7.1"),
            Some("Dart/3.5 (dart:io)"),
            Some("Mozilla/5.0 (compatible; GoogleOther)"),
        ] {
            assert_eq!(
                classify_client_class(ua),
                ClientClass::Browser,
                "expected browser class for UA: {ua:?}"
            );
            assert_eq!(classify_client_class(ua).as_str(), "browser");
        }
    }

    #[test]
    fn test_classify_client_class_search_crawlers() {
        for ua in [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Googlebot-Video/1.0",
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
            "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
            "DuckDuckBot/1.0; (+http://duckduckgo.com/duckduckbot.html)",
            "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1)",
            "GOOGLEBOT/2.1",
        ] {
            assert_eq!(
                classify_client_class(Some(ua)),
                ClientClass::Search,
                "expected search class for UA: {ua}"
            );
            assert_eq!(classify_client_class(Some(ua)).as_str(), "search");
        }
    }

    #[test]
    fn test_classify_client_class_social_unfurlers() {
        for ua in [
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
            "Twitterbot/1.0",
            "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)",
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
            "TelegramBot (like TwitterBot)",
            "WhatsApp/2.23.20.0",
            "Signal-Desktop/7.0.0",
            "Mozilla/5.0 (compatible; Embedly/0.2; +http://support.embed.ly/)",
            "Mozilla/5.0 (compatible; Quora Link Preview/1.0)",
            "ShowYouBot (http://showyou.com/crawler)",
            "Outbrain",
            "Pinterest/0.2 (+https://www.pinterest.com/bot.html)",
            "Mozilla/5.0 (compatible; Pinterestbot/1.0; +https://www.pinterest.com/bot.html)",
            "vkShare",
            "W3C_Validator/1.3",
            "Facebot",
            "ia_archiver",
        ] {
            assert_eq!(
                classify_client_class(Some(ua)),
                ClientClass::Social,
                "expected social class for UA: {ua}"
            );
            assert_eq!(classify_client_class(Some(ua)).as_str(), "social");
        }
    }

    #[test]
    fn test_classify_client_class_search_takes_precedence_over_social() {
        for ua in [
            "Googlebot/2.1 Twitterbot/1.0",
            "Mozilla/5.0 (compatible; bingbot/2.0; facebookexternalhit/1.1)",
            "Applebot/0.1 Slackbot-LinkExpanding",
        ] {
            assert_eq!(
                classify_client_class(Some(ua)),
                ClientClass::Search,
                "search crawler must take precedence over social unfurler for UA: {ua}"
            );
        }
    }

    #[test]
    fn test_client_class_pattern_lists_are_lowercase_disjoint_and_self_matching() {
        let mut seen = HashSet::new();
        for pattern in SEARCH_CRAWLER_PATTERNS {
            assert_eq!(
                *pattern,
                pattern.to_ascii_lowercase(),
                "SEARCH_CRAWLER_PATTERNS entry must be lowercase ASCII: {pattern}"
            );
            assert!(seen.insert(*pattern), "duplicate pattern: {pattern}");
            assert_eq!(
                classify_client_class(Some(pattern)),
                ClientClass::Search,
                "search pattern should classify as search: {pattern}"
            );
        }
        for pattern in SOCIAL_CRAWLER_PATTERNS {
            assert_eq!(
                *pattern,
                pattern.to_ascii_lowercase(),
                "SOCIAL_CRAWLER_PATTERNS entry must be lowercase ASCII: {pattern}"
            );
            assert!(
                seen.insert(*pattern),
                "duplicate or overlapping pattern: {pattern}"
            );
            assert_eq!(
                classify_client_class(Some(pattern)),
                ClientClass::Social,
                "social pattern should classify as social: {pattern}"
            );
        }
    }

    #[test]
    fn test_passthrough_main_backend_overwrites_client_class_and_normalizes_encoding() {
        for (ua, encodings, expected_class, expected_encoding) in [
            (
                Some("Mozilla/5.0 Chrome/131.0.0.0"),
                &["gzip, deflate", "br"][..],
                "browser",
                Some("br, gzip"),
            ),
            (Some("Googlebot/2.1"), &["gzip"][..], "search", Some("gzip")),
            (
                Some("Twitterbot/1.0"),
                &["br;q=0", "identity"][..],
                "social",
                None,
            ),
            (None, &[][..], "browser", None),
        ] {
            let mut builder = http::Request::builder()
                .header(CLIENT_CLASS_HEADER, "untrusted")
                .header(CLIENT_CLASS_HEADER, "duplicate");
            if let Some(ua) = ua {
                builder = builder.header(header::USER_AGENT, ua);
            }
            for encoding in encodings {
                builder = builder.header(header::ACCEPT_ENCODING, *encoding);
            }
            let mut req = builder.body(()).unwrap();
            let headers = passthrough_headers(MAIN_BACKEND, "divine.video", "https");

            apply_passthrough_request_headers(
                &mut req,
                MAIN_BACKEND,
                headers,
                Some(AcceptEncodingPolicy::PreserveBrAndGzip),
            );

            let classes: Vec<_> = req.headers().get_all(CLIENT_CLASS_HEADER).iter().collect();
            assert_eq!(classes, vec![expected_class]);
            let encodings: Vec<_> = req
                .headers()
                .get_all(header::ACCEPT_ENCODING)
                .iter()
                .collect();
            assert_eq!(encodings, expected_encoding.into_iter().collect::<Vec<_>>());
            assert_eq!(req.headers().get(header::HOST).unwrap(), MAIN_BACKEND_HOST);
            assert_eq!(
                req.headers().get("x-original-host").unwrap(),
                "divine.video"
            );
        }
    }

    #[test]
    fn test_passthrough_main_backend_pass_route_overwrites_client_class_without_rewriting_encoding()
    {
        let mut req = http::Request::builder()
            .header(header::USER_AGENT, "Mozilla/5.0 Chrome/131.0.0.0")
            .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
            .header(CLIENT_CLASS_HEADER, "social")
            .body(())
            .unwrap();
        let headers = passthrough_headers(MAIN_BACKEND, "divine.video", "https");

        apply_passthrough_request_headers(&mut req, MAIN_BACKEND, headers, None);

        assert_eq!(req.headers().get(CLIENT_CLASS_HEADER).unwrap(), "browser");
        assert_eq!(
            req.headers().get(header::ACCEPT_ENCODING).unwrap(),
            "gzip, deflate, br, zstd"
        );
    }

    #[test]
    fn test_passthrough_non_main_backend_does_not_stamp_client_class() {
        let mut req = http::Request::builder()
            .header(header::ACCEPT_ENCODING, "x-gzip")
            .body(())
            .unwrap();
        let headers = passthrough_headers(FUNNELCAKE_API_BACKEND, "api.divine.video", "https");

        apply_passthrough_request_headers(
            &mut req,
            FUNNELCAKE_API_BACKEND,
            headers,
            Some(AcceptEncodingPolicy::PreferSingle),
        );

        assert!(!req.headers().contains_key(CLIENT_CLASS_HEADER));
        assert_eq!(req.headers().get(header::ACCEPT_ENCODING).unwrap(), "gzip");
    }

    #[test]
    fn test_profile_headers_overwrite_client_class_and_normalize_encoding() {
        let mut req = http::Request::builder()
            .header(header::USER_AGENT, "Slackbot-LinkExpanding 1.0")
            .header(header::ACCEPT_ENCODING, "gzip, deflate")
            .header(header::ACCEPT_ENCODING, "br")
            .header(CLIENT_CLASS_HEADER, "browser")
            .header(CLIENT_CLASS_HEADER, "search")
            .header("x-forwarded-host", "example.test")
            .header("x-forwarded-proto", "http")
            .body(())
            .unwrap();

        let policy = profile_accept_encoding_policy("GET", is_websocket_upgrade(&req));
        apply_profile_request_headers(&mut req, "alice.divine.video", "https", policy);

        let classes: Vec<_> = req.headers().get_all(CLIENT_CLASS_HEADER).iter().collect();
        assert_eq!(classes, vec!["social"]);
        let encodings: Vec<_> = req
            .headers()
            .get_all(header::ACCEPT_ENCODING)
            .iter()
            .collect();
        assert_eq!(encodings, vec!["br, gzip"]);
        assert_eq!(req.headers().get(header::HOST).unwrap(), MAIN_BACKEND_HOST);
        assert_eq!(
            req.headers().get("x-original-host").unwrap(),
            "alice.divine.video"
        );
        assert_eq!(
            req.headers().get("x-forwarded-host").unwrap(),
            "alice.divine.video"
        );
        assert_eq!(req.headers().get("x-forwarded-proto").unwrap(), "https");
    }

    #[test]
    fn test_profile_preserves_encoding_for_websocket_upgrades() {
        let mut req = http::Request::builder()
            .header(header::UPGRADE, "other/1, WebSocket")
            .header(header::ACCEPT_ENCODING, "gzip, deflate, br")
            .body(())
            .unwrap();

        let policy = profile_accept_encoding_policy("GET", is_websocket_upgrade(&req));
        apply_profile_request_headers(&mut req, "alice.divine.video", "https", policy);

        assert_eq!(
            req.headers().get(header::ACCEPT_ENCODING).unwrap(),
            "gzip, deflate, br"
        );
    }

    #[test]
    fn web_cache_vary_keeps_origin_variants_except_user_agent_when_origin_opts_in() {
        let paired_origin = [
            "X-Original-Host",
            "X-Forwarded-Host",
            "X-Divine-Client-Class",
            "User-Agent",
            "Accept-Encoding",
        ];
        let vary = web_cache_vary(paired_origin.into_iter()).unwrap();
        assert_eq!(
            vary,
            [
                "x-original-host",
                "x-forwarded-host",
                CLIENT_CLASS_HEADER,
                "accept-encoding"
            ]
            .map(HeaderName::from_static)
        );

        for vary in [
            &["user-agent", "accept-encoding"][..],
            &[CLIENT_CLASS_HEADER, "accept-encoding"][..],
            &[CLIENT_CLASS_HEADER, "user-agent", "*"][..],
            &[][..],
        ] {
            assert_eq!(web_cache_vary(vary.iter().copied()), None);
        }
    }

    #[test]
    fn http3_alt_svc_header_advertises_h3_on_the_https_apex() {
        let apex = Url::parse("https://divine.video/").unwrap();
        assert_eq!(
            http3_alt_svc_header(StatusCode::OK, false, supports_http3(&apex)),
            Some(ALT_SVC_H3)
        );
        assert_eq!(
            http3_alt_svc_header(
                StatusCode::SWITCHING_PROTOCOLS,
                false,
                supports_http3(&apex)
            ),
            None
        );
        assert_eq!(
            http3_alt_svc_header(StatusCode::OK, true, supports_http3(&apex)),
            None
        );
        for url in ["http://divine.video/", "https://api.divine.video/"] {
            let url = Url::parse(url).unwrap();
            assert_eq!(
                http3_alt_svc_header(StatusCode::OK, false, supports_http3(&url)),
                None
            );
        }
    }
}

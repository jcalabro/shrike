use std::time::Duration;

use serde::Deserialize;
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::RwLock;

use crate::xrpc::auth::AuthInfo;
use crate::xrpc::error::Error;
use crate::xrpc::ratelimit::{
    MAX_SERVER_DIRECTED_DELAY, ParsedRateLimit, RateLimit, RateLimitKey, RateLimitState,
};
use crate::xrpc::retry::RetryPolicy;

const MAX_RESPONSE_BODY: u64 = 5 << 20; // 5 MB for JSON
const MAX_RAW_RESPONSE_BODY: u64 = 512 << 20; // 512 MB for binary

#[derive(Deserialize)]
struct XrpcErrorBody {
    error: String,
    #[serde(default)]
    message: String,
}

/// XRPC HTTP client for AT Protocol PDS/relay communication.
///
/// Handles authentication, retries with exponential backoff, rate limiting,
/// and response size limits. Use `Client::new` for unauthenticated requests,
/// `Client::with_auth` for authenticated requests, or `Client::create_session`
/// to log in.
///
/// ```no_run
/// use shrike::xrpc::Client;
///
/// # async fn example() -> Result<(), shrike::xrpc::Error> {
/// let client = Client::new("https://bsky.social");
/// let auth = client.create_session("alice.bsky.social", "app-password").await?;
/// // client is now authenticated; subsequent calls include the bearer token
/// # Ok(())
/// # }
/// ```
pub struct Client {
    http: reqwest::Client,
    host: String,
    auth: RwLock<Option<AuthInfo>>,
    retry: RetryPolicy,
    /// Optional ceiling overriding how long one server-reported reset may park
    /// this client's requests to a `(host, nsid)` quota. `None` uses
    /// `min(retry.max_delay, MAX_SERVER_DIRECTED_DELAY)`.
    max_rate_limit_wait: Option<Duration>,
    /// Fraction of each reported `RateLimit-Limit` left unused (0.0..=1.0).
    /// When `remaining <= floor(limit * reserve)`, the quota parks so other
    /// clients sharing the same IP/quota keep headroom.
    rate_limit_reserve: f64,
    /// Most recent rate-limit snapshot advertised by the server (`RateLimit-*`
    /// headers), updated on every response. Lets callers pace themselves before
    /// hitting a 429.
    rate_limit: RwLock<Option<RateLimit>>,
    /// Per-`(host, nsid)` proactive rate-limit parking state.
    rl_state: RateLimitState,
    /// Maximum JSON response body size in bytes (default: 5 MiB).
    max_response_body: u64,
}

impl Client {
    /// Create an unauthenticated client targeting the given host
    /// (e.g., `"https://bsky.social"`).
    pub fn new(host: &str) -> Self {
        Client {
            http: reqwest::Client::new(),
            host: host.to_owned(),
            auth: RwLock::new(None),
            retry: RetryPolicy::default(),
            max_rate_limit_wait: None,
            rate_limit_reserve: 0.0,
            rate_limit: RwLock::new(None),
            rl_state: RateLimitState::new(),
            max_response_body: MAX_RESPONSE_BODY,
        }
    }

    /// Create a client with pre-existing authentication tokens. Use this when
    /// you already have an `AuthInfo` from a previous session.
    pub fn with_auth(host: &str, auth: AuthInfo) -> Self {
        Client {
            http: reqwest::Client::new(),
            host: host.to_owned(),
            auth: RwLock::new(Some(auth)),
            retry: RetryPolicy::default(),
            max_rate_limit_wait: None,
            rate_limit_reserve: 0.0,
            rate_limit: RwLock::new(None),
            rl_state: RateLimitState::new(),
            max_response_body: MAX_RESPONSE_BODY,
        }
    }

    /// Create an unauthenticated client with a custom retry policy.
    pub fn with_retry(host: &str, retry: RetryPolicy) -> Self {
        Client {
            http: reqwest::Client::new(),
            host: host.to_owned(),
            auth: RwLock::new(None),
            retry,
            max_rate_limit_wait: None,
            rate_limit_reserve: 0.0,
            rate_limit: RwLock::new(None),
            rl_state: RateLimitState::new(),
            max_response_body: MAX_RESPONSE_BODY,
        }
    }

    /// Create an unauthenticated client backed by a custom [`reqwest::Client`]
    /// (for example, a shared fleet connection pool from
    /// [`http::bulk_download_client_builder`](super::http::bulk_download_client_builder)).
    pub fn with_http_client(host: &str, http: reqwest::Client) -> Self {
        Client {
            http,
            host: host.to_owned(),
            auth: RwLock::new(None),
            retry: RetryPolicy::default(),
            max_rate_limit_wait: None,
            rate_limit_reserve: 0.0,
            rate_limit: RwLock::new(None),
            rl_state: RateLimitState::new(),
            max_response_body: MAX_RESPONSE_BODY,
        }
    }

    /// Override the maximum JSON response body size in bytes (default: 5 MiB).
    pub fn with_max_response_body(mut self, limit: usize) -> Self {
        self.max_response_body = limit as u64;
        self
    }

    /// Override the retry policy on this client.
    pub fn with_retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Override how long one server-reported reset may park this client's
    /// requests to a `(host, nsid)` quota.
    ///
    /// Bulk callers (such as the backfill engine) raise this to a PDS's full
    /// rate-limit window (e.g., 10 minutes) rather than waking into a quota
    /// known to be spent.
    pub fn with_max_rate_limit_wait(mut self, max_wait: Duration) -> Self {
        self.max_rate_limit_wait = Some(max_wait);
        self
    }

    /// Set the fraction of each reported `RateLimit-Limit` to leave unused
    /// (clamped to `0.0..=1.0`).
    ///
    /// When `RateLimit-Remaining` falls to `floor(limit * reserve)`, the client
    /// parks that `(host, nsid)` quota so other clients behind the same IP
    /// address (such as a live firehose consumer) keep headroom.
    pub fn with_rate_limit_reserve(mut self, reserve: f64) -> Self {
        self.rate_limit_reserve = if reserve.is_finite() {
            reserve.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self
    }

    /// The base host URL configured for this client.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Remaining park duration for `nsid` on this client's configured host, or
    /// `None` if `nsid` is not currently parked by an exhausted quota.
    pub fn rate_limited_remaining(&self, nsid: &str) -> Option<Duration> {
        let key = RateLimitKey {
            host: host_of_url(&self.host),
            nsid: nsid.to_owned(),
        };
        self.rl_state.parked_remaining(&key)
    }

    /// Sleep while `nsid` is parked for this client's host and return how long
    /// was waited.
    ///
    /// Callers that hold a shared resource across a request (such as a
    /// fleet-wide download slot) call this first so a parked host waits
    /// without holding what other hosts need.
    pub async fn wait_rate_limit(&self, nsid: &str) -> Duration {
        let key = RateLimitKey {
            host: host_of_url(&self.host),
            nsid: nsid.to_owned(),
        };
        self.rl_state.wait(&key).await
    }

    /// The most recent rate-limit snapshot advertised by the server, if any.
    ///
    /// Updated from the `RateLimit-*` headers on every response (success or
    /// error). Use it to pace requests proactively — e.g. back off when
    /// [`RateLimit::is_exhausted`] is true or `remaining` is low.
    pub async fn rate_limit(&self) -> Option<RateLimit> {
        self.rate_limit.read().await.clone()
    }

    fn rate_limit_ceiling(&self) -> Duration {
        match self.max_rate_limit_wait {
            Some(max_wait) => max_wait,
            None => self.retry.max_delay.min(MAX_SERVER_DIRECTED_DELAY),
        }
    }

    /// Capture the server's `RateLimit-*` / `Retry-After` headers from a
    /// response, updating both the latest snapshot and the per-`(host, nsid)`
    /// proactive park state.
    async fn record_rate_limit(&self, resp: &reqwest::Response, nsid: &str) {
        if let Some(rl) = RateLimit::from_headers(resp.headers()) {
            *self.rate_limit.write().await = Some(rl);
        }
        if let Some(parsed) = ParsedRateLimit::from_headers(resp.headers()) {
            let host = resp_host(resp);
            let key = RateLimitKey {
                host,
                nsid: nsid.to_owned(),
            };
            self.rl_state.update(
                key,
                &parsed,
                self.rate_limit_ceiling(),
                self.rate_limit_reserve,
            );
        }
    }

    fn xrpc_url(&self, nsid: &str) -> String {
        format!("{}/xrpc/{}", self.host, nsid)
    }

    async fn bearer(&self) -> Option<String> {
        let guard = self.auth.read().await;
        guard.as_ref().map(|a| a.access_jwt.clone())
    }

    async fn refresh_bearer(&self) -> Option<String> {
        let guard = self.auth.read().await;
        guard.as_ref().map(|a| a.refresh_jwt.clone())
    }

    fn apply_auth(
        &self,
        rb: reqwest::RequestBuilder,
        token: Option<&str>,
    ) -> reqwest::RequestBuilder {
        if let Some(t) = token {
            rb.header("Authorization", format!("Bearer {t}"))
        } else {
            rb
        }
    }

    fn parse_retry_after(resp: &reqwest::Response) -> Option<std::time::Duration> {
        let parsed = ParsedRateLimit::from_headers(resp.headers())?;
        parsed.wait_duration_at(crate::platform::unix_time_millis())
    }

    async fn parse_error_response(resp: reqwest::Response) -> Error {
        let status = resp.status().as_u16();

        if status == 429 {
            let retry_after = Self::parse_retry_after(&resp);
            return Error::RateLimited { retry_after };
        }

        let body = match Self::read_body(resp, MAX_RESPONSE_BODY).await {
            Ok(body) => body,
            Err(Error::Network(e)) => return Error::Network(e),
            // Keep the status even when the body is too large to report.
            Err(e) => {
                return Error::Xrpc {
                    status,
                    error: String::from("Unknown"),
                    message: e.to_string(),
                };
            }
        };
        match serde_json::from_slice::<XrpcErrorBody>(&body) {
            Ok(err_body) => Error::Xrpc {
                status,
                error: err_body.error,
                message: err_body.message,
            },
            Err(_) => Error::Xrpc {
                status,
                error: String::from("Unknown"),
                message: String::from_utf8_lossy(&body).into_owned(),
            },
        }
    }

    /// Read a response body, failing as soon as it exceeds `limit` bytes.
    async fn read_body(resp: reqwest::Response, limit: u64) -> Result<Vec<u8>, Error> {
        if let Some(size) = resp.content_length()
            && size > limit
        {
            return Err(Error::ResponseTooLarge { size, limit });
        }
        crate::outbound::read_capped(resp, limit as usize)
            .await?
            // A chunked body's full size is unknown; report the first byte
            // over the limit.
            .ok_or(Error::ResponseTooLarge {
                size: limit + 1,
                limit,
            })
    }

    /// Read and deserialize a JSON response body of at most `self.max_response_body` bytes.
    async fn read_json_with_limit<O: DeserializeOwned>(
        resp: reqwest::Response,
        limit: u64,
    ) -> Result<O, Error> {
        let body = Self::read_body(resp, limit).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Read and deserialize a JSON response body of at most 5 MB.
    async fn read_json<O: DeserializeOwned>(resp: reqwest::Response) -> Result<O, Error> {
        Self::read_json_with_limit(resp, MAX_RESPONSE_BODY).await
    }

    fn is_retryable(status: u16) -> bool {
        status >= 500 || status == 429
    }

    /// Execute an XRPC query (GET /xrpc/{nsid}?{params}).
    ///
    /// Serializes `params` as query parameters and deserializes the JSON response
    /// into `O`. Retries on 5xx and 429 responses according to the retry policy.
    /// Response bodies are limited to `max_response_body` (default 5 MB).
    pub async fn query<P: Serialize, O: DeserializeOwned>(
        &self,
        nsid: &str,
        params: &P,
    ) -> Result<O, Error> {
        let resp = self.query_response(nsid, params).await?;
        Self::read_json_with_limit(resp, self.max_response_body).await
    }

    /// Execute an XRPC query with a per-attempt header hook and return both the
    /// deserialized JSON body and the response headers.
    ///
    /// The `hook` is invoked on *every* attempt inside the retry loop so
    /// per-request authentication or MAC challenge headers can be freshly
    /// generated on retries.
    pub async fn query_with_headers<P, O, F>(
        &self,
        nsid: &str,
        params: &P,
        hook: F,
    ) -> Result<(O, reqwest::header::HeaderMap), Error>
    where
        P: Serialize + ?Sized,
        O: DeserializeOwned,
        F: FnMut() -> Result<reqwest::header::HeaderMap, Error>,
    {
        let (resp, headers) = self.query_response_with_hook(nsid, params, hook).await?;
        let out = Self::read_json_with_limit(resp, self.max_response_body).await?;
        Ok((out, headers))
    }

    /// Execute an XRPC query and return the successful HTTP response with its
    /// body unread.
    ///
    /// Retries and error handling match `query`, but no size limit applies:
    /// the caller reads the body (e.g. via `bytes_stream`) and must bound how
    /// much of it they accept. Useful for streaming large binary outputs, such
    /// as `com.atproto.sync.getRepo` CAR files, without buffering them whole.
    pub async fn query_response<P: Serialize + ?Sized>(
        &self,
        nsid: &str,
        params: &P,
    ) -> Result<reqwest::Response, Error> {
        let (resp, _) = self
            .query_response_with_hook(nsid, params, || Ok(reqwest::header::HeaderMap::new()))
            .await?;
        Ok(resp)
    }

    /// Execute an XRPC query with a per-attempt header hook and return the
    /// successful HTTP response (body unread) along with a clone of its headers.
    pub async fn query_response_with_hook<P, F>(
        &self,
        nsid: &str,
        params: &P,
        mut hook: F,
    ) -> Result<(reqwest::Response, reqwest::header::HeaderMap), Error>
    where
        P: Serialize + ?Sized,
        F: FnMut() -> Result<reqwest::header::HeaderMap, Error>,
    {
        let url = self.xrpc_url(nsid);
        let query = crate::outbound::query_pairs(params)?;
        let bearer = self.bearer().await;
        let max_retries = self.retry.max_retries;

        let req_key = RateLimitKey {
            host: host_of_url(&self.host),
            nsid: nsid.to_owned(),
        };

        let mut last_err: Option<Error> = None;
        for attempt in 0..=max_retries {
            if attempt == 0 {
                self.rl_state.wait(&req_key).await;
            }
            if attempt > 0 {
                // Honor a server-supplied Retry-After (from the previous 429/503)
                // as a floor over the exponential backoff, with jitter.
                let retry_after = match &last_err {
                    Some(Error::RateLimited { retry_after }) => *retry_after,
                    _ => None,
                };
                let delay = self.retry.delay_with_hint(attempt - 1, retry_after);
                crate::platform::sleep(delay).await;
            }

            let extra_headers = hook()?;
            let rb = crate::outbound::apply_user_agent(self.http.get(&url).query(&query));
            let rb = self.apply_auth(rb, bearer.as_deref());
            let rb = if extra_headers.is_empty() {
                rb
            } else {
                rb.headers(extra_headers)
            };

            let resp = match rb.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(Error::Network(e));
                    continue;
                }
            };

            self.record_rate_limit(&resp, nsid).await;
            let status = resp.status();

            if status.is_success() {
                let headers = resp.headers().clone();
                return Ok((resp, headers));
            }

            let status_u16 = status.as_u16();
            if Self::is_retryable(status_u16) && attempt < max_retries {
                let retry_after = Self::parse_retry_after(&resp);
                last_err = Some(Error::RateLimited { retry_after });
                continue;
            }

            return Err(Self::parse_error_response(resp).await);
        }

        Err(last_err.unwrap_or_else(|| Error::Xrpc {
            status: 0,
            error: String::from("Unknown"),
            message: String::from("max retries exceeded"),
        }))
    }

    /// Execute an XRPC procedure (POST /xrpc/{nsid} with JSON body).
    ///
    /// Serializes `input` as the JSON request body and deserializes the JSON
    /// response into `O`. Retries on 5xx and 429 responses. Response bodies
    /// are limited to 5 MB.
    pub async fn procedure<I: Serialize, O: DeserializeOwned>(
        &self,
        nsid: &str,
        input: &I,
    ) -> Result<O, Error> {
        self.procedure_with_params(nsid, &(), input).await
    }

    /// Execute an XRPC procedure (POST) with query parameters, JSON input, and JSON output.
    pub async fn procedure_with_params<P: Serialize + ?Sized, I: Serialize, O: DeserializeOwned>(
        &self,
        nsid: &str,
        params: &P,
        input: &I,
    ) -> Result<O, Error> {
        let query_pairs = crate::outbound::query_pairs(params)?;
        let url = self.xrpc_url(nsid);
        let bearer = self.bearer().await;
        let body = serde_json::to_vec(input)?;
        let max_retries = self.retry.max_retries;

        let req_key = RateLimitKey {
            host: host_of_url(&self.host),
            nsid: nsid.to_owned(),
        };

        let mut last_err: Option<Error> = None;
        for attempt in 0..=max_retries {
            if attempt == 0 {
                self.rl_state.wait(&req_key).await;
            }
            if attempt > 0 {
                // Honor a server-supplied Retry-After (from the previous 429/503)
                // as a floor over the exponential backoff, with jitter.
                let retry_after = match &last_err {
                    Some(Error::RateLimited { retry_after }) => *retry_after,
                    _ => None,
                };
                let delay = self.retry.delay_with_hint(attempt - 1, retry_after);
                crate::platform::sleep(delay).await;
            }

            let mut rb = self
                .http
                .post(&url)
                .header("Content-Type", "application/json")
                .body(body.clone());
            if !query_pairs.is_empty() {
                rb = rb.query(&query_pairs);
            }
            let rb = crate::outbound::apply_user_agent(rb);
            let rb = self.apply_auth(rb, bearer.as_deref());

            let resp = match rb.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(Error::Network(e));
                    continue;
                }
            };

            self.record_rate_limit(&resp, nsid).await;
            let status = resp.status();

            if status.is_success() {
                return Self::read_json(resp).await;
            }

            let status_u16 = status.as_u16();
            if Self::is_retryable(status_u16) && attempt < max_retries {
                let retry_after = Self::parse_retry_after(&resp);
                last_err = Some(Error::RateLimited { retry_after });
                continue;
            }

            return Err(Self::parse_error_response(resp).await);
        }

        Err(last_err.unwrap_or_else(|| Error::Xrpc {
            status: 0,
            error: String::from("Unknown"),
            message: String::from("max retries exceeded"),
        }))
    }

    /// Execute an XRPC query returning raw binary bytes (GET).
    ///
    /// Same as `query` but returns the response body as `Vec<u8>` instead of
    /// deserializing JSON. Response bodies are limited to 512 MB. Useful for
    /// endpoints like `com.atproto.sync.getRepo` that return CAR files; use
    /// `query_response` to stream large bodies instead of buffering them.
    pub async fn query_raw(&self, nsid: &str, params: &impl Serialize) -> Result<Vec<u8>, Error> {
        let resp = self.query_response(nsid, params).await?;
        Self::read_body(resp, MAX_RAW_RESPONSE_BODY).await
    }

    /// Execute an XRPC procedure with a raw binary body (POST).
    ///
    /// Sends `body` with the given `content_type` and returns the JSON response
    /// as `serde_json::Value`. Useful for uploading blobs. Response bodies are
    /// limited to 5 MB.
    pub async fn procedure_raw(
        &self,
        nsid: &str,
        body: Vec<u8>,
        content_type: &str,
    ) -> Result<serde_json::Value, Error> {
        self.procedure_raw_with_params(nsid, &(), body, content_type)
            .await
    }

    /// Execute an XRPC procedure with query parameters, JSON input, and raw binary output.
    pub async fn procedure_bytes_with_params<P: Serialize + ?Sized, I: Serialize>(
        &self,
        nsid: &str,
        params: &P,
        input: &I,
    ) -> Result<Vec<u8>, Error> {
        let body = serde_json::to_vec(input)?;
        self.procedure_raw_bytes_with_params(nsid, params, body, "application/json")
            .await
    }

    /// Execute an XRPC procedure with query parameters, raw binary input, and raw binary output.
    pub async fn procedure_raw_bytes_with_params<P: Serialize + ?Sized>(
        &self,
        nsid: &str,
        params: &P,
        body: Vec<u8>,
        content_type: &str,
    ) -> Result<Vec<u8>, Error> {
        let resp = self
            .procedure_raw_response(nsid, params, body, content_type)
            .await?;
        Self::read_body(resp, MAX_RAW_RESPONSE_BODY).await
    }

    /// Execute an XRPC procedure with query parameters and a raw binary body (POST).
    pub async fn procedure_raw_with_params<P: Serialize + ?Sized>(
        &self,
        nsid: &str,
        params: &P,
        body: Vec<u8>,
        content_type: &str,
    ) -> Result<serde_json::Value, Error> {
        let resp = self
            .procedure_raw_response(nsid, params, body, content_type)
            .await?;
        Self::read_json(resp).await
    }

    async fn procedure_raw_response<P: Serialize + ?Sized>(
        &self,
        nsid: &str,
        params: &P,
        body: Vec<u8>,
        content_type: &str,
    ) -> Result<reqwest::Response, Error> {
        let query_pairs = crate::outbound::query_pairs(params)?;
        let url = self.xrpc_url(nsid);
        let bearer = self.bearer().await;
        let max_retries = self.retry.max_retries;

        let req_key = RateLimitKey {
            host: host_of_url(&self.host),
            nsid: nsid.to_owned(),
        };

        let mut last_err: Option<Error> = None;
        for attempt in 0..=max_retries {
            if attempt == 0 {
                self.rl_state.wait(&req_key).await;
            }
            if attempt > 0 {
                // Honor a server-supplied Retry-After (from the previous 429/503)
                // as a floor over the exponential backoff, with jitter.
                let retry_after = match &last_err {
                    Some(Error::RateLimited { retry_after }) => *retry_after,
                    _ => None,
                };
                let delay = self.retry.delay_with_hint(attempt - 1, retry_after);
                crate::platform::sleep(delay).await;
            }

            let mut rb = self
                .http
                .post(&url)
                .header("Content-Type", content_type)
                .body(body.clone());
            if !query_pairs.is_empty() {
                rb = rb.query(&query_pairs);
            }
            let rb = crate::outbound::apply_user_agent(rb);
            let rb = self.apply_auth(rb, bearer.as_deref());

            let resp = match rb.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(Error::Network(e));
                    continue;
                }
            };

            self.record_rate_limit(&resp, nsid).await;
            let status = resp.status();

            if status.is_success() {
                return Ok(resp);
            }

            let status_u16 = status.as_u16();
            if Self::is_retryable(status_u16) && attempt < max_retries {
                let retry_after = Self::parse_retry_after(&resp);
                last_err = Some(Error::RateLimited { retry_after });
                continue;
            }

            return Err(Self::parse_error_response(resp).await);
        }

        Err(last_err.unwrap_or_else(|| Error::Xrpc {
            status: 0,
            error: String::from("Unknown"),
            message: String::from("max retries exceeded"),
        }))
    }

    /// Create a session by logging in with a handle/DID and password.
    ///
    /// Calls `com.atproto.server.createSession` and stores the returned tokens
    /// so that subsequent requests on this client are authenticated.
    pub async fn create_session(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<AuthInfo, Error> {
        let url = self.xrpc_url("com.atproto.server.createSession");
        let body = serde_json::json!({
            "identifier": identifier,
            "password": password,
        });
        let body_bytes = serde_json::to_vec(&body)?;

        let rb = self
            .http
            .post(&url)
            .header("Content-Type", "application/json")
            .body(body_bytes);
        let resp = crate::outbound::apply_user_agent(rb).send().await?;

        self.record_rate_limit(&resp, "com.atproto.server.createSession")
            .await;
        let status = resp.status();
        if status.is_success() {
            let auth: AuthInfo = Self::read_json(resp).await?;
            let mut guard = self.auth.write().await;
            *guard = Some(auth.clone());
            return Ok(auth);
        }

        Err(Self::parse_error_response(resp).await)
    }

    /// Refresh the current session using the stored refresh token.
    ///
    /// Calls `com.atproto.server.refreshSession` and updates the stored tokens.
    pub async fn refresh_session(&self) -> Result<AuthInfo, Error> {
        let url = self.xrpc_url("com.atproto.server.refreshSession");
        let refresh_jwt = self.refresh_bearer().await;

        let rb = crate::outbound::apply_user_agent(self.http.post(&url));
        let rb = self.apply_auth(rb, refresh_jwt.as_deref());

        let resp = rb.send().await?;

        self.record_rate_limit(&resp, "com.atproto.server.refreshSession")
            .await;
        let status = resp.status();
        if status.is_success() {
            let auth: AuthInfo = Self::read_json(resp).await?;
            let mut guard = self.auth.write().await;
            *guard = Some(auth.clone());
            return Ok(auth);
        }

        Err(Self::parse_error_response(resp).await)
    }

    /// Delete the current session (logout).
    ///
    /// Calls `com.atproto.server.deleteSession` and clears the stored tokens.
    pub async fn delete_session(&self) -> Result<(), Error> {
        let url = self.xrpc_url("com.atproto.server.deleteSession");
        let refresh_jwt = self.refresh_bearer().await;

        let rb = crate::outbound::apply_user_agent(self.http.post(&url));
        let rb = self.apply_auth(rb, refresh_jwt.as_deref());

        let resp = rb.send().await?;

        self.record_rate_limit(&resp, "com.atproto.server.deleteSession")
            .await;
        let status = resp.status();
        if status.is_success() {
            let mut guard = self.auth.write().await;
            *guard = None;
            return Ok(());
        }

        Err(Self::parse_error_response(resp).await)
    }
}

/// Extract `host` (or `host:port`) from a base URL, or `""` if unparseable.
fn host_of_url(base: &str) -> String {
    reqwest::Url::parse(base)
        .ok()
        .map(|u| host_port_of_url(&u))
        .unwrap_or_default()
}

/// Extract the final post-redirect host (`host` or `host:port`) from a response.
fn resp_host(resp: &reqwest::Response) -> String {
    host_port_of_url(resp.url())
}

fn host_port_of_url(u: &reqwest::Url) -> String {
    match (u.host_str(), u.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_owned(),
        (None, _) => String::new(),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::Query,
        http::StatusCode,
        routing::{get, post},
    };
    use serde::Deserialize;
    use serde_json::json;
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    async fn start_mock() -> String {
        let app =
            Router::new()
                .route(
                    "/xrpc/com.example.ping",
                    get(|| async { Json(json!({"message": "pong"})) }),
                )
                .route(
                    "/xrpc/com.example.echo",
                    post(|Json(body): Json<serde_json::Value>| async move {
                        Json(json!({"echoed": body}))
                    }),
                )
                .route(
                    "/xrpc/com.example.fail",
                    get(|| async {
                        (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": "InvalidRequest", "message": "bad"})),
                        )
                    }),
                )
                .route(
                    "/xrpc/com.example.ratelimit",
                    get(|| async {
                        (
                            StatusCode::TOO_MANY_REQUESTS,
                            [("retry-after", "5")],
                            Json(json!({"error": "RateLimited", "message": "slow down"})),
                        )
                    }),
                )
                .route(
                    "/xrpc/com.example.servererror",
                    get(|| async {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": "InternalError", "message": "boom"})),
                        )
                    }),
                )
                .route(
                    "/xrpc/com.example.authcheck",
                    get(|headers: axum::http::HeaderMap| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        Json(json!({"authorization": auth}))
                    }),
                )
                .route(
                    "/xrpc/com.example.largeresponse",
                    get(|| async {
                        // Return 1 MB of JSON data
                        let data: Vec<String> =
                            (0..10_000).map(|i| format!("item-{i:06}")).collect();
                        Json(json!({"items": data}))
                    }),
                )
                .route(
                    "/xrpc/com.example.queryparams",
                    get(|Query(params): Query<HashMap<String, String>>| async move {
                        Json(json!({"received": params}))
                    }),
                )
                .route(
                    "/xrpc/com.example.ratelimited_ok",
                    get(|| async {
                        (
                            StatusCode::OK,
                            [
                                ("ratelimit-limit", "3000"),
                                ("ratelimit-remaining", "2998"),
                                ("ratelimit-reset", "1700000000"),
                                ("ratelimit-policy", "3000;w=300"),
                            ],
                            Json(json!({"message": "pong"})),
                        )
                    }),
                )
                .route(
                    "/xrpc/com.atproto.server.createSession",
                    post(|| async {
                        Json(json!({
                            "accessJwt": "test-access",
                            "refreshJwt": "test-refresh",
                            "handle": "alice.test",
                            "did": "did:plc:test123456789abcdefghij"
                        }))
                    }),
                );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn query_returns_json() {
        let url = start_mock().await;
        let client = Client::new(&url);
        let result: serde_json::Value = client.query("com.example.ping", &json!({})).await.unwrap();
        assert_eq!(result["message"], "pong");
    }

    #[tokio::test]
    async fn captures_ratelimit_headers_on_success() {
        // L25: RateLimit-* headers on a successful response must be captured for
        // proactive pacing.
        let url = start_mock().await;
        let client = Client::new(&url);
        assert!(client.rate_limit().await.is_none(), "none before any call");

        let _: serde_json::Value = client
            .query("com.example.ratelimited_ok", &json!({}))
            .await
            .unwrap();

        let rl = client.rate_limit().await.expect("rate limit captured");
        assert_eq!(rl.limit, Some(3000));
        assert_eq!(rl.remaining, Some(2998));
        assert_eq!(rl.reset, Some(1_700_000_000));
        assert_eq!(rl.policy.as_deref(), Some("3000;w=300"));
        assert!(!rl.is_exhausted());
    }

    #[tokio::test]
    async fn rate_limit_none_when_server_sends_no_headers() {
        let url = start_mock().await;
        let client = Client::new(&url);
        let _: serde_json::Value = client.query("com.example.ping", &json!({})).await.unwrap();
        assert!(
            client.rate_limit().await.is_none(),
            "no RateLimit-* headers → no snapshot"
        );
    }

    #[tokio::test]
    async fn procedure_posts_json() {
        let url = start_mock().await;
        let client = Client::new(&url);
        let result: serde_json::Value = client
            .procedure("com.example.echo", &json!({"text": "hi"}))
            .await
            .unwrap();
        assert_eq!(result["echoed"]["text"], "hi");
    }

    #[tokio::test]
    async fn xrpc_error_parsed() {
        let url = start_mock().await;
        let client = Client::new(&url);
        let err = client
            .query::<_, serde_json::Value>("com.example.fail", &json!({}))
            .await
            .unwrap_err();
        match err {
            Error::Xrpc { status, error, .. } => {
                assert_eq!(status, 400);
                assert_eq!(error, "InvalidRequest");
            }
            other => panic!("expected Xrpc error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn create_session() {
        let url = start_mock().await;
        let client = Client::new(&url);
        let auth = client
            .create_session("alice.test", "password")
            .await
            .unwrap();
        assert_eq!(auth.access_jwt, "test-access");
        assert_eq!(auth.did.as_str(), "did:plc:test123456789abcdefghij");
    }

    // --- RetryPolicy tests ---

    #[test]
    fn retry_policy_delay_for_attempt_zero() {
        let policy = RetryPolicy::default();
        assert_eq!(
            policy.delay_for_attempt(0),
            std::time::Duration::from_millis(500)
        );
    }

    #[test]
    fn retry_policy_delay_doubles_each_attempt() {
        let policy = RetryPolicy::default();
        assert_eq!(
            policy.delay_for_attempt(0),
            std::time::Duration::from_millis(500)
        );
        assert_eq!(
            policy.delay_for_attempt(1),
            std::time::Duration::from_millis(1000)
        );
        assert_eq!(
            policy.delay_for_attempt(2),
            std::time::Duration::from_millis(2000)
        );
    }

    #[test]
    fn retry_policy_max_delay_cap() {
        let policy = RetryPolicy {
            max_retries: 10,
            base_delay: std::time::Duration::from_millis(500),
            max_delay: std::time::Duration::from_secs(30),
        };
        // attempt 10 would be 500ms * 2^10 = 512_000ms without cap
        let delay = policy.delay_for_attempt(10);
        assert_eq!(delay, std::time::Duration::from_secs(30));
    }

    #[test]
    fn retry_policy_default_values() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.max_retries, 3);
        assert_eq!(policy.base_delay, std::time::Duration::from_millis(500));
        assert_eq!(policy.max_delay, std::time::Duration::from_secs(30));
    }

    // --- Client construction tests ---

    #[test]
    fn client_new_has_no_auth() {
        // Client::new should construct successfully with no auth.
        let client = Client::new("https://bsky.social");
        let _ = client;
    }

    #[tokio::test]
    async fn client_with_auth_stores_token() {
        use crate::syntax::{Did, Handle};
        use crate::xrpc::auth::AuthInfo;

        let auth = AuthInfo {
            access_jwt: "my-access-token".to_owned(),
            refresh_jwt: "my-refresh-token".to_owned(),
            handle: Handle::try_from("alice.test").unwrap(),
            did: Did::try_from("did:plc:test123456789abcdefghij").unwrap(),
        };
        let client = Client::with_auth("https://bsky.social", auth);
        // bearer() reads the stored auth
        let bearer = client.bearer().await;
        assert_eq!(bearer.as_deref(), Some("my-access-token"));
        let refresh = client.refresh_bearer().await;
        assert_eq!(refresh.as_deref(), Some("my-refresh-token"));
    }

    // --- Error handling tests ---

    #[tokio::test]
    async fn rate_limit_429_returns_rate_limited_error() {
        let url = start_mock().await;
        // Disable retries so the 429 is returned immediately.
        let client = Client::with_retry(
            &url,
            RetryPolicy {
                max_retries: 0,
                base_delay: std::time::Duration::from_millis(1),
                max_delay: std::time::Duration::from_millis(1),
            },
        );
        let err = client
            .query::<_, serde_json::Value>("com.example.ratelimit", &json!({}))
            .await
            .unwrap_err();
        match err {
            Error::RateLimited { retry_after } => {
                assert_eq!(retry_after, Some(std::time::Duration::from_secs(5)));
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn server_error_500_returns_xrpc_error() {
        let url = start_mock().await;
        let client = Client::with_retry(
            &url,
            RetryPolicy {
                max_retries: 0,
                base_delay: std::time::Duration::from_millis(1),
                max_delay: std::time::Duration::from_millis(1),
            },
        );
        let err = client
            .query::<_, serde_json::Value>("com.example.servererror", &json!({}))
            .await
            .unwrap_err();
        match err {
            Error::Xrpc { status, error, .. } => {
                assert_eq!(status, 500);
                assert_eq!(error, "InternalError");
            }
            other => panic!("expected Xrpc error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn network_timeout_returns_network_error() {
        // Connect to a port that is not listening — reqwest will get a connection refused.
        // Use zero retries to avoid 3.5s of exponential backoff in tests.
        let client = Client::with_retry(
            "http://127.0.0.1:1",
            RetryPolicy {
                max_retries: 0,
                ..RetryPolicy::default()
            },
        );
        let err = client
            .query::<_, serde_json::Value>("com.example.ping", &json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Network(_)),
            "expected Network error, got {err:?}"
        );
    }

    // --- Auth header tests ---

    #[tokio::test]
    async fn bearer_token_sent_when_auth_set() {
        use crate::syntax::{Did, Handle};
        use crate::xrpc::auth::AuthInfo;

        let url = start_mock().await;
        let auth = AuthInfo {
            access_jwt: "super-secret-token".to_owned(),
            refresh_jwt: "refresh".to_owned(),
            handle: Handle::try_from("alice.test").unwrap(),
            did: Did::try_from("did:plc:test123456789abcdefghij").unwrap(),
        };
        let client = Client::with_auth(&url, auth);
        let result: serde_json::Value = client
            .query("com.example.authcheck", &json!({}))
            .await
            .unwrap();
        assert_eq!(result["authorization"], "Bearer super-secret-token");
    }

    #[tokio::test]
    async fn no_auth_header_when_no_auth_set() {
        let url = start_mock().await;
        let client = Client::new(&url);
        let result: serde_json::Value = client
            .query("com.example.authcheck", &json!({}))
            .await
            .unwrap();
        // No Authorization header should be sent, so the server sees an empty string.
        assert_eq!(result["authorization"], "");
    }

    // --- Response size tests ---

    #[tokio::test]
    async fn query_raw_large_response_succeeds() {
        let url = start_mock().await;
        let client = Client::new(&url);
        // query_raw returns bytes; 1 MB of JSON should succeed (well under 512 MB limit).
        let bytes = client
            .query_raw("com.example.largeresponse", &json!({}))
            .await
            .unwrap();
        assert!(!bytes.is_empty());
        // Must be valid JSON containing items.
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed["items"].is_array());
        assert_eq!(parsed["items"].as_array().unwrap().len(), 10_000);
    }

    #[test]
    fn response_too_large_error_carries_size_and_limit() {
        let err = Error::ResponseTooLarge {
            size: 600,
            limit: 512,
        };
        let msg = err.to_string();
        assert!(msg.contains("600"));
        assert!(msg.contains("512"));
    }

    // --- Query params test ---

    #[derive(serde::Serialize, Deserialize)]
    struct MultiParams {
        alpha: String,
        beta: u32,
    }

    #[tokio::test]
    async fn query_with_multiple_params() {
        let url = start_mock().await;
        let client = Client::new(&url);
        let params = MultiParams {
            alpha: "hello".to_owned(),
            beta: 42,
        };
        let result: serde_json::Value = client
            .query("com.example.queryparams", &params)
            .await
            .unwrap();
        assert_eq!(result["received"]["alpha"], "hello");
        assert_eq!(result["received"]["beta"], "42");
    }

    // --- Body caps and streaming ---

    #[tokio::test]
    async fn read_body_caps_endless_chunked_body() {
        // Regression: query_raw checked Content-Length, then buffered the whole
        // body, so a chunked response was unbounded. This never returned.
        use crate::outbound::test_server::{Body, serve};
        let resp = reqwest::get(serve(Body::Endless).await).await.unwrap();
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            Client::read_body(resp, 1 << 20),
        )
        .await
        .expect("cap must apply while reading")
        .unwrap_err();
        assert!(matches!(
            err,
            Error::ResponseTooLarge {
                size: 1_048_577,
                limit: 1_048_576
            }
        ));
    }

    #[tokio::test]
    async fn read_body_reports_declared_oversized_length() {
        use crate::outbound::test_server::{Body, serve};
        let body = Body::Length {
            declared: 2000,
            len: 2000,
        };
        let resp = reqwest::get(serve(body).await).await.unwrap();
        let err = Client::read_body(resp, 1000).await.unwrap_err();
        assert!(matches!(
            err,
            Error::ResponseTooLarge {
                size: 2000,
                limit: 1000
            }
        ));
    }

    #[tokio::test]
    async fn read_body_accepts_chunked_body_at_limit() {
        use crate::outbound::test_server::{Body, serve};
        let resp = reqwest::get(serve(Body::Chunked { len: 40_000 }).await)
            .await
            .unwrap();
        let body = Client::read_body(resp, 40_000).await.unwrap();
        assert_eq!(body, vec![b'x'; 40_000]);
    }

    #[tokio::test]
    async fn query_response_streams_body_and_maps_errors() {
        use futures::StreamExt;
        let url = start_mock().await;
        let client = Client::new(&url);

        let resp = client
            .query_response("com.example.largeresponse", &json!({}))
            .await
            .unwrap();
        let mut stream = std::pin::pin!(resp.bytes_stream());
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            body.extend_from_slice(&chunk.unwrap());
        }
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["items"].as_array().unwrap().len(), 10_000);

        let err = client
            .query_response("com.example.fail", &json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Xrpc { status: 400, ref error, .. } if error == "InvalidRequest")
        );
    }

    /// Run `call` against a one-shot server, failing if it never returns.
    async fn against_with_http<T>(
        http: reqwest::Client,
        status: u16,
        body: crate::outbound::test_server::Body,
        call: impl AsyncFnOnce(Client) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let url = crate::outbound::test_server::serve_status(status, body).await;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            call(
                Client::with_http_client(&url, http).with_retry_policy(RetryPolicy {
                    max_retries: 0,
                    ..RetryPolicy::default()
                }),
            ),
        )
        .await
        .expect("body cap must apply while reading")
    }

    async fn against<T>(
        status: u16,
        body: crate::outbound::test_server::Body,
        call: impl AsyncFnOnce(Client) -> Result<T, Error>,
    ) -> Result<T, Error> {
        against_with_http(reqwest::Client::new(), status, body, call).await
    }

    fn is_json_cap(err: &Error) -> bool {
        matches!(
            err,
            Error::ResponseTooLarge { size, limit: MAX_RESPONSE_BODY } if *size == MAX_RESPONSE_BODY + 1
        )
    }

    #[tokio::test]
    async fn json_methods_cap_endless_chunked_bodies() {
        // Regression: these checked Content-Length, then let reqwest buffer the
        // whole body, so a chunked response was unbounded.
        use crate::outbound::test_server::Body::Endless;
        let http = reqwest::Client::new();
        let err = against_with_http(http.clone(), 200, Endless, async |c| {
            c.query::<_, serde_json::Value>("com.example.q", &json!({}))
                .await
        })
        .await
        .unwrap_err();
        assert!(is_json_cap(&err), "{err:?}");

        let err = against_with_http(http.clone(), 200, Endless, async |c| {
            c.procedure::<_, serde_json::Value>("com.example.p", &json!({}))
                .await
        })
        .await
        .unwrap_err();
        assert!(is_json_cap(&err), "{err:?}");

        let err = against_with_http(http.clone(), 200, Endless, async |c| {
            c.procedure_raw("com.example.p", vec![1, 2, 3], "application/octet-stream")
                .await
        })
        .await
        .unwrap_err();
        assert!(is_json_cap(&err), "{err:?}");

        let err = against_with_http(http.clone(), 200, Endless, async |c| {
            c.create_session("a", "b").await
        })
        .await
        .unwrap_err();
        assert!(is_json_cap(&err), "{err:?}");

        let err = against_with_http(http, 200, Endless, async |c| c.refresh_session().await)
            .await
            .unwrap_err();
        assert!(is_json_cap(&err), "{err:?}");
    }

    #[tokio::test]
    async fn json_methods_reject_declared_oversized_length() {
        use crate::outbound::test_server::Body;
        let len = MAX_RESPONSE_BODY as usize + 1;
        let err = against(
            200,
            Body::Length {
                declared: len,
                len: 0,
            },
            async |c| {
                c.query::<_, serde_json::Value>("com.example.q", &json!({}))
                    .await
            },
        )
        .await
        .unwrap_err();
        assert!(is_json_cap(&err), "{err:?}");
    }

    #[tokio::test]
    async fn error_body_is_capped_but_keeps_status() {
        use crate::outbound::test_server::Body::Endless;
        let err = against(400, Endless, async |c| {
            c.query::<_, serde_json::Value>("com.example.q", &json!({}))
                .await
        })
        .await
        .unwrap_err();
        match err {
            Error::Xrpc {
                status,
                error,
                message,
            } => {
                assert_eq!(status, 400);
                assert_eq!(error, "Unknown");
                assert!(message.contains("response too large"), "{message}");
            }
            other => panic!("expected Xrpc error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn non_json_error_body_becomes_message() {
        use crate::outbound::test_server::Body::Chunked;
        let err = against(403, Chunked { len: 5 }, async |c| {
            c.query::<_, serde_json::Value>("com.example.q", &json!({}))
                .await
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err, Error::Xrpc { status: 403, ref error, ref message } if error == "Unknown" && message == "xxxxx"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn invalid_json_body_is_a_json_error() {
        use crate::outbound::test_server::Body::Chunked;
        let err = against(200, Chunked { len: 5 }, async |c| {
            c.query::<_, serde_json::Value>("com.example.q", &json!({}))
                .await
        })
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Json(_)), "{err:?}");
    }
}

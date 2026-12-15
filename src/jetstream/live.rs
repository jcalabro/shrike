//! The proposal-0015 live tail: WebSocket dial, framing, dedup, reconnect, and
//! optional dictionary zstd, written against portable transport traits.
//!
//! This module owns the *live* half of a Jetstream v2 stream. It dials
//! `subscribeEvents`, reads proposal-0015 frames (text, or binary zstd frames
//! decoded against a fetched dictionary), deduplicates by the Jetstream
//! sequence, batches matching events for the consumer, and reconnects with
//! bounded exponential backoff across disconnects — resuming inclusively from
//! the last processed sequence. It mirrors the control flow of the Go client's
//! `liveConsumer` while speaking the plan's wire contract: the path
//! `/xrpc/network.bsky.jetstream.subscribeEvents`, the `xrpc.v1.json`
//! subprotocol, repeated `kinds`/`dids`/`collections` query parameters, and a
//! `cursor` — never the `maxMessageSizeBytes` parameter, which would silently
//! drop oversized events and markers.
//!
//! Framing itself lives in [`super::event::parse_live_frame`]; this module
//! drives it and layers the connection lifecycle on top. The WebSocket and
//! dictionary-fetch transports are abstracted behind [`WsTransport`] and
//! [`DictionarySource`] so the same run loop serves the native
//! (`tokio-tungstenite`) and browser (`gloo-net`) adapters and can be driven by
//! a deterministic in-memory transport in tests.
//!
//! # Error handling
//!
//! Terminal (fatal) errors — a frame from a non-v2 endpoint, an unusable
//! subprotocol, or `CursorTooOld` on this credential-free live tail — are
//! delivered to the consumer as a final `Err` item, in order after any buffered
//! batch, and then the tail stops. Recoverable conditions are *surfaced in
//! order* through [`DeliverySink::recoverable`] and the tail keeps going, as in
//! the Go client: a malformed data frame or a failed zstd frame is reported and
//! the connection kept; a disconnect, read failure, or reconnectable protocol
//! error (e.g. `ConsumerTooSlow`) is reported once before the backoff-paced
//! redial. A consumer returning `false` from either callback stops the tail
//! cleanly. Advisory `#info` frames are delivered as [`Delivery::Info`].
//!
//! The archive bearer key is never attached to the dictionary fetch or the
//! WebSocket upgrade: both endpoints are unauthenticated.

use core::future::Future;
use core::time::Duration;

use futures::future::{Either, select};

use super::archive::{BodyReadError, parse_xrpc_error, read_body_bounded};
use super::cancel::CancelToken;
use super::compression::{decompress_bounded, parse_dictionary_id};
use super::config::Cursor;
use super::error::{Error, Result};
use super::event::{Batch, Delivery, Event, LiveFrame, parse_live_frame};
use super::filter::Filter;
use super::transport::{HttpRequest, HttpTransport};

/// The XRPC method the live tail subscribes to.
pub const SUBSCRIBE_METHOD: &str = "network.bsky.jetstream.subscribeEvents";
/// The XRPC method that serves the current live zstd dictionary.
pub const DICTIONARY_METHOD: &str = "network.bsky.jetstream.getZstdDictionary";
/// The WebSocket subprotocol the v2 live tail negotiates. An empty server echo
/// (the lexicon default, identical framing) is also accepted.
pub const XRPC_SUBPROTOCOL: &str = "xrpc.v1.json";

/// Go's `defaultLiveReadLimit` (32 MiB): the largest WebSocket message accepted,
/// which also caps the decompressed size of a binary frame.
pub const DEFAULT_LIVE_READ_LIMIT: usize = 32 << 20;
/// The default maximum number of events per delivered batch (Go default).
pub const DEFAULT_MAX_BATCH: usize = 64;
/// The default partial-batch flush delay (Go default): a non-empty batch is
/// flushed after this much quiet even if it has not reached [`DEFAULT_MAX_BATCH`].
pub const DEFAULT_FLUSH_DELAY: Duration = Duration::from_millis(20);
/// The default base reconnect backoff (Go default).
pub const DEFAULT_BACKOFF_BASE: Duration = Duration::from_millis(250);
/// The default maximum reconnect backoff (Go default).
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// A bounded exponential reconnect backoff. Deterministic (no jitter) so tests
/// under a paused clock are reproducible.
#[derive(Debug, Clone, Copy)]
pub struct LiveBackoff {
    /// The delay before the first reconnect; doubles each consecutive failure.
    pub base_delay: Duration,
    /// The ceiling on the computed delay.
    pub max_delay: Duration,
}

impl LiveBackoff {
    /// The delay before the reconnect with 0-based index `n`: `base * 2^n`,
    /// saturating and capped at `max_delay`.
    pub fn delay(&self, n: u32) -> Duration {
        let shift = n.min(16);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.base_delay.saturating_mul(factor).min(self.max_delay)
    }
}

impl Default for LiveBackoff {
    fn default() -> Self {
        LiveBackoff {
            base_delay: DEFAULT_BACKOFF_BASE,
            max_delay: DEFAULT_BACKOFF_MAX,
        }
    }
}

/// Where a live subscription starts.
#[derive(Debug, Clone, Copy)]
pub enum LiveCursor {
    /// Start at the current tip: no `cursor` parameter is sent. This is a
    /// distinct state from a sequence of `0` (which would replay everything).
    Tip,
    /// Resume from a [`Cursor`]. A sequence resume is **exclusive**, as in Go's
    /// `WithLiveCursor`: delivery continues strictly after `Seq(n)` (the
    /// server's inclusive replay of `n` is deduplicated), so a persisted
    /// [`super::Batch::last_cursor`] can be passed back verbatim.
    Resume(Cursor),
}

/// The live tail's configuration. Built and validated by the client builder in a
/// later milestone; the defaults here match the Go client.
///
/// `Clone` lets the replay/live engine derive a fresh live config (with an
/// updated resume cursor) for each archive→live cutover without disturbing the
/// original.
#[derive(Clone)]
pub struct LiveConfig {
    /// The normalized target authority (see [`super::normalize_host`]).
    pub host: String,
    /// Whether to dial over `wss` (true) or `ws` (false).
    pub secure: bool,
    /// The subscription filter (query parameters and post-decode re-check).
    pub filter: Filter,
    /// Where to start.
    pub cursor: LiveCursor,
    /// Whether to negotiate dictionary zstd compression (enabled by default).
    pub compression: bool,
    /// The read limit: the largest WebSocket message and decompressed frame.
    pub read_limit: usize,
    /// The maximum number of events per delivered batch.
    pub max_batch: usize,
    /// The partial-batch flush delay.
    pub flush_delay: Duration,
    /// The reconnect backoff policy.
    pub backoff: LiveBackoff,
}

impl LiveConfig {
    /// A config for `host` with the Go-matching defaults, an empty (match-all)
    /// filter, and tip-start.
    pub fn new(host: impl Into<String>, secure: bool) -> Self {
        LiveConfig {
            host: host.into(),
            secure,
            filter: Filter::new(),
            cursor: LiveCursor::Tip,
            compression: true,
            read_limit: DEFAULT_LIVE_READ_LIMIT,
            max_batch: DEFAULT_MAX_BATCH,
            flush_delay: DEFAULT_FLUSH_DELAY,
            backoff: LiveBackoff::default(),
        }
    }

    /// Validate the parts that must hold before any I/O: the filter and, when a
    /// resume cursor is set, its live-domain bounds. `pub(crate)` so the
    /// replay/live engine can fail fast on an invalid live config up front,
    /// before it does any archive work.
    pub(crate) fn validate(&self) -> Result<()> {
        // Fail fast on a host that is not a bare authority (userinfo, embedded
        // scheme, path, whitespace, or empty) before any archive work begins. The
        // dialed/fetched authority is canonicalized again at the URL-construction
        // boundary (`subscribe_url` and `HttpDictionarySource::url`), which is the
        // actual enforcement point; this call only rejects a bad host early so the
        // engine does not replay the archive before discovering the live host is
        // unusable. No bearer key rides the live or dictionary requests, so this
        // is host-confusion defense, not a credential guard.
        super::config::normalize_host(&self.host)?;
        if self.max_batch == 0 {
            return Err(Error::InvalidConfig("max_batch must be >= 1"));
        }
        if self.read_limit == 0 {
            return Err(Error::InvalidConfig("read_limit must be >= 1"));
        }
        self.filter.validate()?;
        if let LiveCursor::Resume(cursor) = self.cursor {
            cursor.validate_live()?;
        }
        Ok(())
    }
}

/// One WebSocket application message: a UTF-8 text frame or a binary frame.
///
/// Control frames (ping, pong, close) are handled inside the transport adapter
/// and never surface here; a clean close is reported as `Ok(None)` from
/// [`WsConnection::read`].
#[derive(Debug, Clone)]
pub enum WsMessage {
    /// A text frame: proposal-0015 JSON.
    Text(Vec<u8>),
    /// A binary frame: one complete zstd frame (on a compressed connection).
    Binary(Vec<u8>),
}

/// A recoverable read failure on an established connection. The tail flushes any
/// pending batch and reconnects; the message is bounded and redacted.
#[derive(Debug, thiserror::Error)]
#[error("live read error: {message}")]
pub struct WsError {
    message: String,
}

impl WsError {
    /// Construct a read error, bounding the (already redacted) message.
    pub fn new(message: impl Into<String>) -> Self {
        let mut message = message.into();
        super::error::truncate_on_char_boundary(
            &mut message,
            super::error::MAX_PROTOCOL_MESSAGE_LEN,
        );
        WsError { message }
    }
}

/// The failure modes of a WebSocket dial.
#[derive(Debug)]
pub enum DialError {
    /// A transport-level failure establishing the connection. Recoverable: the
    /// tail reconnects after backoff.
    Transport(String),
    /// The server rejected the upgrade with an HTTP status and an optional body.
    /// For XRPC this carries an error name (e.g. `CursorTooOld`,
    /// `UnknownZstdDictionary`); the body is parsed by the tail.
    Http {
        /// The HTTP status of the rejection.
        status: u16,
        /// The (bounded) response body, an XRPC error envelope when present.
        body: Vec<u8>,
    },
    /// The server negotiated a subprotocol other than `xrpc.v1.json` or an empty
    /// echo. Fatal: the framing contract cannot be assumed.
    Subprotocol(String),
    /// The dial was cancelled.
    Canceled,
}

/// An established live WebSocket connection.
///
/// The adapter answers server pings transparently and surfaces only application
/// messages. [`WsConnection::read`] resolves to `Ok(Some(_))` for each message,
/// `Ok(None)` on a clean close, and `Err(_)` on a mid-stream failure. Neither
/// future is required to be `Send`, so the browser adapter (whose socket is
/// `!Send`) satisfies the trait as-is.
pub trait WsConnection {
    /// Read the next application message, or `None` at a clean close.
    fn read(&mut self) -> impl Future<Output = core::result::Result<Option<WsMessage>, WsError>>;

    /// Close the connection. Best-effort; errors are ignored.
    fn close(&mut self) -> impl Future<Output = ()>;
}

/// A transport that dials the live WebSocket.
pub trait WsTransport {
    /// The connection type this transport produces.
    type Conn: WsConnection;

    /// Dial `url`, requesting `subprotocol`, and resolve to a connection or a
    /// [`DialError`]. The adapter must verify the negotiated subprotocol and
    /// surface a pre-upgrade HTTP rejection as [`DialError::Http`].
    fn dial(
        &self,
        url: String,
        subprotocol: &'static str,
    ) -> impl Future<Output = core::result::Result<Self::Conn, DialError>>;
}

/// A source of the live zstd dictionary, fetched unauthenticated.
pub trait DictionarySource {
    /// Fetch the dictionary with the given `id`, or the current dictionary when
    /// `id` is `None`. Returns the raw structured-dictionary bytes.
    fn fetch(&self, id: Option<u32>) -> impl Future<Output = Result<Vec<u8>>>;
}

/// The largest zstd dictionary accepted from `getZstdDictionary`. Real
/// dictionaries are small (the Go server trains ~100 KiB); this cap bounds a
/// hostile or misconfigured response far above any legitimate dictionary while
/// keeping the failure recoverable (the tail degrades to uncompressed).
pub const MAX_DICTIONARY_BYTES: u64 = 8 << 20;

/// The largest error body read from a rejected dictionary fetch before parsing
/// the XRPC envelope. Error envelopes are tiny; this only bounds a hostile body.
const MAX_DICT_ERROR_BODY: u64 = 64 << 10;

/// A [`DictionarySource`] that fetches the live zstd dictionary over HTTP.
///
/// The fetch is **unauthenticated**: `getZstdDictionary` is a public,
/// CDN-cacheable endpoint, and the archive bearer key is never attached to it.
/// The request carries no authorization header by construction. Any failure
/// (transport, non-2xx, oversized body, or an unparsable dictionary) is returned
/// as an error; the live tail treats every dictionary failure as a safe,
/// recoverable degrade to uncompressed frames.
///
/// `Clone` (when the transport is cloneable) lets the engine hand a fresh copy
/// to each live tail it builds across cutovers; the transport clone shares its
/// underlying connection pool.
#[derive(Clone)]
pub struct HttpDictionarySource<T> {
    transport: T,
    host: String,
    secure: bool,
    read_limit: u64,
    cancel: CancelToken,
}

impl<T: HttpTransport> HttpDictionarySource<T> {
    /// Build a source that fetches from `host` over `transport`, dialing `https`
    /// when `secure`. The dictionary endpoint is unauthenticated, so cleartext is
    /// permitted here even off loopback — no secret is exposed.
    pub fn new(transport: T, host: impl Into<String>, secure: bool, cancel: CancelToken) -> Self {
        HttpDictionarySource {
            transport,
            host: host.into(),
            secure,
            read_limit: MAX_DICTIONARY_BYTES,
            cancel,
        }
    }

    /// The `getZstdDictionary` URL, with an `id` query parameter when a specific
    /// dictionary is requested (omitted to fetch the server's current one).
    fn url(&self, id: Option<u32>) -> Result<String> {
        dictionary_url(&self.host, self.secure, id)
    }
}

/// Build the `getZstdDictionary` URL for `host`, canonicalizing the authority so
/// a URL-shaped host cannot smuggle a scheme, path, or userinfo into the fetched
/// origin. [`HttpDictionarySource::new`] is infallible and stores the host
/// verbatim, so this fetch boundary is where the host is validated. A free
/// function (like [`subscribe_url`]) so it is testable without a transport.
fn dictionary_url(host: &str, secure: bool, id: Option<u32>) -> Result<String> {
    let host = super::config::normalize_host(host)?;
    let scheme = if secure { "https" } else { "http" };
    let base = format!("{scheme}://{host}/xrpc/{DICTIONARY_METHOD}");
    let mut url =
        url::Url::parse(&base).map_err(|_| Error::InvalidConfig("invalid dictionary host"))?;
    if let Some(id) = id {
        url.query_pairs_mut().append_pair("id", &id.to_string());
    }
    Ok(url.into())
}

impl<T: HttpTransport> DictionarySource for HttpDictionarySource<T> {
    async fn fetch(&self, id: Option<u32>) -> Result<Vec<u8>> {
        let url = self.url(id)?;
        // No authorization header: the endpoint is unauthenticated.
        let response = self.transport.send(HttpRequest::get(url)).await?;
        if !response.is_success() {
            let status = response.status;
            let body = read_body_bounded(response.body, MAX_DICT_ERROR_BODY, &self.cancel)
                .await
                .unwrap_or_default();
            return Err(parse_xrpc_error(&body, status));
        }
        match read_body_bounded(response.body, self.read_limit, &self.cancel).await {
            Ok(bytes) => Ok(bytes),
            Err(BodyReadError::TooLarge) => {
                Err(Error::InvalidDictionary("dictionary exceeds size limit"))
            }
            Err(BodyReadError::Canceled) => Err(Error::Canceled),
            // Bounded reads have no expected length, so this cannot occur here;
            // classify defensively as a retryable transport fault (dictionary
            // fetch failures degrade to uncompressed either way).
            Err(BodyReadError::Truncated) => Err(Error::Transport {
                message: "dictionary body was truncated".to_owned(),
                retryable: true,
            }),
            Err(BodyReadError::Transport(err)) => Err(err.into()),
        }
    }
}

/// The consumer's delivery sink. Each method resolves to `false` when the
/// consumer has gone away, at which point the tail shuts down cleanly. An `Err`
/// item passed to `deliver` is always terminal and is the last thing delivered;
/// ordered *recoverable* errors (a malformed frame, a failed zstd frame, a
/// disconnect about to be retried) arrive through `recoverable` and the stream
/// continues after them, matching the Go client's `emit(nil, err)` contract.
pub trait DeliverySink {
    /// Deliver one stream item. Returns `false` to stop the tail.
    fn deliver(
        &mut self,
        item: core::result::Result<Delivery, Error>,
    ) -> impl Future<Output = bool>;

    /// Report one ordered, recoverable error. The stream continues after it.
    /// Returns `false` to stop the tail.
    fn recoverable(&mut self, error: Error) -> impl Future<Output = bool>;
}

/// Build the `subscribeEvents` WebSocket URL with repeated filter parameters.
///
/// `wire_cursor` is the signed cursor value to send (omitted for a from-tip
/// start), and `dict_id` the negotiated dictionary ID when compression is
/// active. DIDs and collections are sorted so the URL is deterministic for
/// tests; parameter order is not significant to the server.
pub fn subscribe_url(
    host: &str,
    secure: bool,
    filter: &Filter,
    wire_cursor: Option<i64>,
    dict_id: Option<u32>,
) -> Result<String> {
    // Canonicalize the authority here (the dial boundary) so a URL-shaped host
    // cannot smuggle a scheme, path, or userinfo into the dialed origin
    // (CWE-601). This is the single enforcement point for the WebSocket dial,
    // independent of how the caller built the config.
    let host = super::config::normalize_host(host)?;
    let scheme = if secure { "wss" } else { "ws" };
    let base = format!("{scheme}://{host}/xrpc/{SUBSCRIBE_METHOD}");
    let mut url = url::Url::parse(&base).map_err(|_| Error::InvalidConfig("invalid live host"))?;
    {
        let mut query = url.query_pairs_mut();
        for kind in filter.kind_wire_tokens() {
            query.append_pair("kinds", kind);
        }
        let mut dids: Vec<&str> = filter.did_wire_tokens().collect();
        dids.sort_unstable();
        for did in dids {
            query.append_pair("dids", did);
        }
        let mut collections: Vec<String> = filter.collection_wire_tokens().collect();
        collections.sort_unstable();
        for collection in &collections {
            query.append_pair("collections", collection);
        }
        if let Some(cursor) = wire_cursor {
            query.append_pair("cursor", &cursor.to_string());
        }
        if let Some(id) = dict_id {
            query.append_pair("zstdDictionary", &id.to_string());
        }
    }
    Ok(url.into())
}

/// The negotiated compression state of the tail.
enum DictState {
    /// Compression is off — either disabled by config or permanently disabled
    /// after a dictionary failure.
    Off,
    /// Compression is on with the given dictionary ID and raw bytes.
    Active { id: u32, bytes: Vec<u8> },
}

impl DictState {
    /// The dictionary ID to send on dial, if any.
    fn id(&self) -> Option<u32> {
        match self {
            DictState::Off => None,
            DictState::Active { id, .. } => Some(*id),
        }
    }

    /// The dictionary bytes for decoding a binary frame, if compression is on.
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            DictState::Off => None,
            DictState::Active { bytes, .. } => Some(bytes),
        }
    }
}

/// The cross-session dedup and resume state.
struct StreamState {
    /// The highest processed sequence. A frame with `seq <= last_seq` is a
    /// duplicate (the server replays inclusively on reconnect) and dropped.
    last_seq: u64,
    /// Whether any event has advanced `last_seq` past its initial value; once
    /// true, reconnects resume from `last_seq` rather than the configured cursor.
    seen_any: bool,
}

/// What the tail should do after a session ends.
enum SessionOutcome {
    /// Reconnect after reporting the cause as a recoverable error and applying
    /// backoff (reset when the session progressed). Matches the Go loop, which
    /// emits a "reconnecting" error and sleeps before every redial.
    Reconnect(Error),
    /// Stop the tail. `Ok(())` on clean cancellation or after a terminal error
    /// was already delivered.
    Stop,
}

/// The result of one connected session.
struct SessionResult {
    /// What to do next.
    outcome: SessionOutcome,
    /// Whether the session advanced the cursor (drives backoff reset).
    progressed: bool,
}

/// The live tail. Generic over the WebSocket transport and dictionary source so
/// the same run loop serves native, browser, and test transports.
pub struct LiveConsumer<W, D> {
    ws: W,
    dict: D,
    config: LiveConfig,
    cancel: CancelToken,
    /// An optional shared watermark of the highest *accepted* (pre-filter)
    /// sequence, mirroring the Go consumer's `LastSeq`. The engine uses it for
    /// re-backfill resume points and stall detection.
    seen: Option<std::sync::Arc<core::sync::atomic::AtomicU64>>,
}

impl<W, D> LiveConsumer<W, D>
where
    W: WsTransport,
    D: DictionarySource,
{
    /// Build a live consumer, validating the configuration before any I/O.
    pub fn new(ws: W, dict: D, config: LiveConfig, cancel: CancelToken) -> Result<Self> {
        config.validate()?;
        Ok(LiveConsumer {
            ws,
            dict,
            config,
            cancel,
            seen: None,
        })
    }

    /// Publish the highest accepted (pre-filter) sequence into `watermark` as
    /// the tail runs. Used by the replay engine.
    pub(crate) fn with_seen_watermark(
        mut self,
        watermark: std::sync::Arc<core::sync::atomic::AtomicU64>,
    ) -> Self {
        self.seen = Some(watermark);
        self
    }

    /// Run the live tail, delivering ordered, deduplicated batches (and advisory
    /// `#info` frames) to `sink` until cancellation, a terminal error, or the
    /// consumer going away. A terminal error is delivered as a final `Err` item
    /// before the loop returns.
    pub async fn run<S: DeliverySink>(self, sink: &mut S) -> Result<()> {
        let mut state = StreamState {
            last_seq: initial_last_seq(&self.config.cursor),
            seen_any: false,
        };
        let mut dict = match self.initial_dict_state().await {
            Some(dict) => dict,
            // Cancelled while fetching the starting dictionary.
            None => return Ok(()),
        };
        let mut backoff_n: u32 = 0;

        loop {
            if self.cancel.is_cancelled() {
                return Ok(());
            }

            let conn = match self.dial(&state, &dict, sink).await {
                DialAttempt::Connected(conn) => conn,
                DialAttempt::Stop => return Ok(()),
                DialAttempt::Reconnect(cause) => {
                    // Report the failed dial as an ordered recoverable error,
                    // then back off before the redial, as in Go.
                    if !sink.recoverable(cause).await
                        || !self
                            .backoff_sleep(self.config.backoff.delay(backoff_n))
                            .await
                    {
                        return Ok(());
                    }
                    backoff_n = backoff_n.saturating_add(1);
                    continue;
                }
                DialAttempt::RecoverDict(cause) => {
                    // A pre-upgrade dictionary rejection: refetch the current
                    // dictionary (or degrade to uncompressed), report the
                    // rejection, and redial after the current backoff. The
                    // backoff keeps doubling — a rotation is not progress — so
                    // a fleet that keeps rejecting IDs is paced, not hammered.
                    if !self.recover_dict(&mut dict).await {
                        return Ok(());
                    }
                    if !sink.recoverable(cause).await
                        || !self
                            .backoff_sleep(self.config.backoff.delay(backoff_n))
                            .await
                    {
                        return Ok(());
                    }
                    backoff_n = backoff_n.saturating_add(1);
                    continue;
                }
            };

            let result = self.session(conn, &mut state, &mut dict, sink).await;
            match result.outcome {
                SessionOutcome::Stop => return Ok(()),
                SessionOutcome::Reconnect(cause) => {
                    if result.progressed {
                        backoff_n = 0;
                    }
                    if !sink.recoverable(cause).await
                        || !self
                            .backoff_sleep(self.config.backoff.delay(backoff_n))
                            .await
                    {
                        return Ok(());
                    }
                    backoff_n = backoff_n.saturating_add(1);
                }
            }
        }
    }

    /// Fetch and validate the starting dictionary state, racing cancellation so
    /// a stalled fetch cannot wedge shutdown. Returns `None` if cancelled.
    async fn initial_dict_state(&self) -> Option<DictState> {
        if !self.config.compression {
            return Some(DictState::Off);
        }
        self.fetch_dict_cancelable(None).await
    }

    /// Fetch dictionary state, racing cancellation. `None` means cancelled; a
    /// fetch/parse failure still resolves to `Some(DictState::Off)` (degrade to
    /// uncompressed), matching [`fetch_dict_state`]. This is the one place the
    /// engine races a dictionary fetch, so it covers every [`DictionarySource`]
    /// impl — the dial, read, and backoff paths already race cancellation.
    async fn fetch_dict_cancelable(&self, id: Option<u32>) -> Option<DictState> {
        if self.cancel.is_cancelled() {
            return None;
        }
        let fetch = fetch_dict_state(&self.dict, id);
        let cancelled = self.cancel.cancelled();
        futures::pin_mut!(fetch, cancelled);
        match select(fetch, cancelled).await {
            Either::Left((state, _)) => Some(state),
            Either::Right(_) => None,
        }
    }

    /// Recover from a rejected dictionary, racing cancellation. Returns `false`
    /// if cancelled (the caller stops). Otherwise refetches the current
    /// dictionary and adopts it only if it differs from the one just rejected;
    /// a same-ID refetch or a fetch/parse failure degrades to uncompressed for
    /// the tail's lifetime.
    async fn recover_dict(&self, dict: &mut DictState) -> bool {
        let rejected = dict.id();
        let next = match self.fetch_dict_cancelable(None).await {
            Some(next) => next,
            None => return false,
        };
        *dict = match next {
            DictState::Active { id, bytes } if Some(id) != rejected => {
                DictState::Active { id, bytes }
            }
            // Same ID back (or a fetch/parse failure): uncompressed for good.
            _ => DictState::Off,
        };
        true
    }

    /// Attempt one dial, mapping a pre-upgrade rejection or dictionary rotation
    /// onto the next action. Terminal errors are delivered to `sink` here.
    async fn dial<S: DeliverySink>(
        &self,
        state: &StreamState,
        dict: &DictState,
        sink: &mut S,
    ) -> DialAttempt<W::Conn> {
        let wire_cursor = wire_cursor(&self.config.cursor, state);
        let url = match subscribe_url(
            &self.config.host,
            self.config.secure,
            &self.config.filter,
            wire_cursor,
            dict.id(),
        ) {
            Ok(url) => url,
            Err(err) => {
                sink.deliver(Err(err)).await;
                return DialAttempt::Stop;
            }
        };

        let dial = self.ws.dial(url, XRPC_SUBPROTOCOL);
        let cancelled = self.cancel.cancelled();
        futures::pin_mut!(dial, cancelled);
        match select(dial, cancelled).await {
            Either::Right(_) => DialAttempt::Stop,
            Either::Left((Ok(conn), _)) => DialAttempt::Connected(conn),
            Either::Left((Err(err), _)) => self.handle_dial_error(err, sink).await,
        }
    }

    /// Map a [`DialError`] onto the next action. A pre-upgrade dictionary
    /// rejection yields [`DialAttempt::RecoverDict`], which the run loop resolves
    /// by refetching against the current dictionary state before redialing; a
    /// fatal error is delivered to `sink` here.
    async fn handle_dial_error<S: DeliverySink>(
        &self,
        err: DialError,
        sink: &mut S,
    ) -> DialAttempt<W::Conn> {
        match err {
            DialError::Canceled => DialAttempt::Stop,
            DialError::Transport(_) => DialAttempt::Reconnect(Error::Transport {
                message: "live dial failed".to_owned(),
                retryable: true,
            }),
            DialError::Subprotocol(_) => {
                sink.deliver(Err(Error::Capability(
                    "server negotiated an unsupported subprotocol",
                )))
                .await;
                DialAttempt::Stop
            }
            DialError::Http { status, body } => {
                let err = super::archive::parse_xrpc_error(&body, status);
                match classify_protocol(&err) {
                    ProtoAction::Fatal => {
                        sink.deliver(Err(err)).await;
                        DialAttempt::Stop
                    }
                    ProtoAction::DictRotation => DialAttempt::RecoverDict(err),
                    ProtoAction::Reconnect => DialAttempt::Reconnect(err),
                }
            }
        }
    }

    /// Read one connected session to its end.
    async fn session<S: DeliverySink>(
        &self,
        mut conn: W::Conn,
        state: &mut StreamState,
        dict: &mut DictState,
        sink: &mut S,
    ) -> SessionResult {
        let mut batch: Vec<Event> = Vec::new();
        let mut progressed = false;
        // The partial-batch flush deadline, anchored when the batch becomes
        // non-empty — not re-armed per message — so a steady sub-delay event
        // trickle still flushes within `flush_delay`, matching the Go engine's
        // free-running flush ticker (max-delay semantics, not a quiet-period
        // debounce).
        let mut flush_deadline: Option<crate::platform::Deadline> = None;

        loop {
            if batch.is_empty() {
                flush_deadline = None;
            } else if flush_deadline.is_none() {
                flush_deadline = Some(crate::platform::deadline_after(self.config.flush_delay));
            }
            let timer = flush_deadline.map(crate::platform::time_until);

            match next_read(&mut conn, &self.cancel, timer).await {
                ReadStep::Cancelled => {
                    deliver_batch(&mut batch, sink).await;
                    conn.close().await;
                    return SessionResult {
                        outcome: SessionOutcome::Stop,
                        progressed,
                    };
                }
                ReadStep::FlushTimer => {
                    if !deliver_batch(&mut batch, sink).await {
                        conn.close().await;
                        return SessionResult {
                            outcome: SessionOutcome::Stop,
                            progressed,
                        };
                    }
                }
                ReadStep::Closed | ReadStep::Failed => {
                    // Flush the pending batch; if the consumer has gone away the
                    // tail must stop rather than reconnect (matches FlushTimer).
                    let alive = deliver_batch(&mut batch, sink).await;
                    conn.close().await;
                    return SessionResult {
                        outcome: if alive {
                            SessionOutcome::Reconnect(Error::Transport {
                                message: "live connection lost".to_owned(),
                                retryable: true,
                            })
                        } else {
                            SessionOutcome::Stop
                        },
                        progressed,
                    };
                }
                ReadStep::Message(message) => {
                    match decode_message(message, dict, self.config.read_limit) {
                        MsgDecode::Skip => {}
                        MsgDecode::Recoverable(err) => {
                            // A malformed data frame or a failed zstd frame:
                            // report it in order and keep the connection, as in
                            // Go (one bad frame must not drop the tail).
                            if !deliver_batch(&mut batch, sink).await
                                || !sink.recoverable(err).await
                            {
                                conn.close().await;
                                return SessionResult {
                                    outcome: SessionOutcome::Stop,
                                    progressed,
                                };
                            }
                        }
                        MsgDecode::TooLarge => {
                            // An oversized message: the connection is torn down
                            // and redialed, matching Go's read-limit kill.
                            let alive = deliver_batch(&mut batch, sink).await;
                            conn.close().await;
                            return SessionResult {
                                outcome: if alive {
                                    SessionOutcome::Reconnect(Error::Transport {
                                        message: "live message exceeded the read limit".to_owned(),
                                        retryable: true,
                                    })
                                } else {
                                    SessionOutcome::Stop
                                },
                                progressed,
                            };
                        }
                        MsgDecode::Frame(LiveFrame::Event(event)) => {
                            match self
                                .accept_event(event, state, &mut batch, &mut progressed, sink)
                                .await
                            {
                                EventStep::Continue => {}
                                EventStep::Stop => {
                                    conn.close().await;
                                    return SessionResult {
                                        outcome: SessionOutcome::Stop,
                                        progressed,
                                    };
                                }
                            }
                        }
                        MsgDecode::Frame(LiveFrame::Info(info)) => {
                            if !deliver_batch(&mut batch, sink).await
                                || !sink.deliver(Ok(Delivery::Info(info))).await
                            {
                                conn.close().await;
                                return SessionResult {
                                    outcome: SessionOutcome::Stop,
                                    progressed,
                                };
                            }
                        }
                        MsgDecode::Fatal(err) => {
                            // Flush pending events, then deliver the terminal
                            // error — but only if the consumer is still there.
                            // Per the DeliverySink contract, once `deliver`
                            // returns false the sink must not be called again.
                            if deliver_batch(&mut batch, sink).await {
                                sink.deliver(Err(err)).await;
                            }
                            conn.close().await;
                            return SessionResult {
                                outcome: SessionOutcome::Stop,
                                progressed,
                            };
                        }
                        MsgDecode::Proto(err) => {
                            // Flush pending events before acting on the protocol
                            // error. If the consumer has gone away, stop now —
                            // don't reconnect or recover a dictionary for a sink
                            // that requested shutdown (the terminal Err in the
                            // fatal case would also be unreceivable).
                            let alive = deliver_batch(&mut batch, sink).await;
                            conn.close().await;
                            if !alive {
                                return SessionResult {
                                    outcome: SessionOutcome::Stop,
                                    progressed,
                                };
                            }
                            return match classify_protocol(&err) {
                                ProtoAction::Fatal => {
                                    sink.deliver(Err(err)).await;
                                    SessionResult {
                                        outcome: SessionOutcome::Stop,
                                        progressed,
                                    }
                                }
                                ProtoAction::DictRotation => {
                                    // Refresh (or shed) the dictionary, then
                                    // report and back off through the normal
                                    // reconnect path, as in Go.
                                    if !self.recover_dict(dict).await {
                                        return SessionResult {
                                            outcome: SessionOutcome::Stop,
                                            progressed,
                                        };
                                    }
                                    SessionResult {
                                        outcome: SessionOutcome::Reconnect(err),
                                        progressed,
                                    }
                                }
                                ProtoAction::Reconnect => SessionResult {
                                    outcome: SessionOutcome::Reconnect(err),
                                    progressed,
                                },
                            };
                        }
                    }
                }
            }
        }
    }

    /// Apply dedup, cursor advance, and filtering to one event, batching it when
    /// it matches and flushing a full batch.
    async fn accept_event<S: DeliverySink>(
        &self,
        event: Event,
        state: &mut StreamState,
        batch: &mut Vec<Event>,
        progressed: &mut bool,
        sink: &mut S,
    ) -> EventStep {
        // Duplicate: the server replays inclusively, so drop anything at or
        // below the high-water mark.
        if event.seq <= state.last_seq {
            return EventStep::Continue;
        }
        state.last_seq = event.seq;
        state.seen_any = true;
        *progressed = true;
        // Publish the accepted (pre-filter) watermark for the engine's
        // re-backfill/stall accounting, like the Go consumer's LastSeq.
        if let Some(watermark) = &self.seen {
            watermark.fetch_max(event.seq, core::sync::atomic::Ordering::Relaxed);
        }

        // Advance the cursor for every event, but only deliver those the exact
        // filter admits (the server's coarser query may over-match).
        if !self.config.filter.matches(&event) {
            return EventStep::Continue;
        }
        batch.push(event);
        if batch.len() >= self.config.max_batch && !deliver_batch(batch, sink).await {
            return EventStep::Stop;
        }
        EventStep::Continue
    }

    /// Sleep for `delay`, racing cancellation. Returns `false` if cancelled.
    async fn backoff_sleep(&self, delay: Duration) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let sleep = crate::platform::sleep(delay);
        let cancelled = self.cancel.cancelled();
        futures::pin_mut!(sleep, cancelled);
        matches!(select(sleep, cancelled).await, Either::Left(_))
    }
}

/// The outcome of a dial attempt, resolved against cancellation and protocol
/// classification.
enum DialAttempt<C> {
    /// A live connection.
    Connected(C),
    /// Reconnect after reporting the cause and applying backoff.
    Reconnect(Error),
    /// A pre-upgrade dictionary rejection: refetch the current dictionary (or
    /// degrade to uncompressed), report the cause, and reconnect after backoff.
    RecoverDict(Error),
    /// Stop the tail.
    Stop,
}

/// Whether an accepted event's handling should continue or stop the tail.
enum EventStep {
    /// Keep reading.
    Continue,
    /// The consumer went away; stop.
    Stop,
}

/// The initial dedup high-water mark for a starting cursor. A sequence resume is
/// **exclusive**, as in Go's `WithLiveCursor`: delivery resumes strictly after
/// `n`, so the mark is `n` itself (the server's inclusive replay of `n` is the
/// at-least-once overlap this deduplicates). Tip and timestamp starts begin at
/// `0`.
fn initial_last_seq(cursor: &LiveCursor) -> u64 {
    match cursor {
        LiveCursor::Tip => 0,
        LiveCursor::Resume(Cursor::Seq(n)) => *n,
        LiveCursor::Resume(Cursor::Timestamp(_)) => 0,
    }
}

/// The wire cursor to send on the next dial: the last processed sequence once any
/// event has been seen, otherwise the configured resume value (omitted for tip).
fn wire_cursor(cursor: &LiveCursor, state: &StreamState) -> Option<i64> {
    if state.seen_any {
        return Some(state.last_seq as i64);
    }
    match cursor {
        LiveCursor::Tip => None,
        LiveCursor::Resume(c) => Some(c.to_wire()),
    }
}

/// Fetch the dictionary identified by `id` (or the current one) and validate its
/// structured header, yielding an [`DictState`]. Any failure degrades to
/// uncompressed (`Off`), which is a safe, recoverable fallback.
async fn fetch_dict_state<D: DictionarySource>(source: &D, id: Option<u32>) -> DictState {
    match source.fetch(id).await {
        Ok(bytes) => match parse_dictionary_id(&bytes) {
            Ok(id) => DictState::Active { id, bytes },
            Err(_) => DictState::Off,
        },
        Err(_) => DictState::Off,
    }
}

/// How a protocol error name maps onto the tail's next action.
enum ProtoAction {
    /// Terminal for the whole tail (e.g. `CursorTooOld` on a pure-live stream).
    Fatal,
    /// The server rotated its dictionary; refetch and reconnect.
    DictRotation,
    /// Reconnectable (e.g. `ConsumerTooSlow`).
    Reconnect,
}

/// Classify a server error for the credential-free live tail. `CursorTooOld` is
/// fatal here because there is no archive loop to re-enter; the engine layers a
/// different policy when it owns a backfill path. `InvalidFrame` (a non-v2
/// endpoint) is always fatal.
fn classify_protocol(err: &Error) -> ProtoAction {
    match err {
        Error::InvalidFrame(_) => ProtoAction::Fatal,
        Error::Protocol { name, .. } => match name.as_str() {
            "UnknownZstdDictionary" => ProtoAction::DictRotation,
            // Permanent errors: retrying replays the same rejection forever.
            // `CursorTooOld` is terminal for the credential-free tail (no
            // archive loop to re-enter); a malformed request (`InvalidRequest`,
            // e.g. a bad filter) never succeeds on redial.
            "CursorTooOld" | "InvalidRequest" => ProtoAction::Fatal,
            // Transient (e.g. `ConsumerTooSlow`) and unknown names: reconnect.
            // An unknown name is treated as transient so a future error type is
            // never wrongly made terminal.
            _ => ProtoAction::Reconnect,
        },
        _ => ProtoAction::Reconnect,
    }
}

/// The decode outcome of one WebSocket message.
#[allow(clippy::large_enum_variant)]
enum MsgDecode {
    /// Ignore this message (forward-compatible unknown `$type` or a stray
    /// binary frame on an uncompressed connection).
    Skip,
    /// A parsed frame.
    Frame(LiveFrame),
    /// A per-frame recoverable failure (a malformed data frame or a failed zstd
    /// frame): reported in order, connection kept, as in Go.
    Recoverable(Error),
    /// The message exceeded the read limit: tear down and reconnect (the shape
    /// Go's `SetReadLimit` connection kill produces).
    TooLarge,
    /// A frame from a non-v2 endpoint: fatal.
    Fatal(Error),
    /// A terminal `error` frame; classified by name.
    Proto(Error),
}

/// Decode one WebSocket message into a frame or an action.
fn decode_message(message: WsMessage, dict: &DictState, read_limit: usize) -> MsgDecode {
    match message {
        WsMessage::Text(bytes) => {
            // The built-in transports cap accepted messages, but `WsTransport`
            // is public and injectable: bound the text frame here too so a
            // custom adapter cannot force an oversized parse.
            if bytes.len() > read_limit {
                return MsgDecode::TooLarge;
            }
            classify_frame(parse_live_frame(&bytes))
        }
        WsMessage::Binary(bytes) => match dict.bytes() {
            // Uncompressed connection: ignore stray binary frames (Go parity).
            None => MsgDecode::Skip,
            Some(dictionary) => match decompress_bounded(&bytes, read_limit, Some(dictionary)) {
                Ok(json) => classify_frame(parse_live_frame(&json)),
                // A malformed compressed frame is reported and the connection
                // kept, as in Go, where DecodeAll failures are surfaced per
                // frame without dropping the tail.
                Err(err) => MsgDecode::Recoverable(err),
            },
        },
    }
}

/// Map a [`parse_live_frame`] result onto a [`MsgDecode`]. A per-frame malformed
/// event is reported as a recoverable error (never delivered, cursor not
/// advanced) while its valid siblings on the same connection still flow.
fn classify_frame(parsed: Result<Option<LiveFrame>>) -> MsgDecode {
    match parsed {
        Ok(Some(frame)) => MsgDecode::Frame(frame),
        Ok(None) => MsgDecode::Skip,
        Err(err @ Error::InvalidFrame(_)) => MsgDecode::Fatal(err),
        Err(err @ Error::Protocol { .. }) => MsgDecode::Proto(err),
        // MalformedEvent / InvalidRecord / InvalidTimestamp and any other
        // per-frame error: surface it in order, keep the connection.
        Err(err) => MsgDecode::Recoverable(err),
    }
}

/// Flush a pending batch to the sink, clearing it. Returns `false` if the
/// consumer has gone away.
async fn deliver_batch<S: DeliverySink>(batch: &mut Vec<Event>, sink: &mut S) -> bool {
    if batch.is_empty() {
        return true;
    }
    let events = core::mem::take(batch);
    sink.deliver(Ok(Delivery::Batch(Batch::new(events)))).await
}

/// One step of the read loop: a message, a clean close, a read failure, the
/// partial-batch flush timer firing, or cancellation.
enum ReadStep {
    /// An application message.
    Message(WsMessage),
    /// A clean close.
    Closed,
    /// A mid-stream read failure.
    Failed,
    /// The flush timer fired (only armed when a batch is pending).
    FlushTimer,
    /// Cancellation was requested.
    Cancelled,
}

/// Read the next message, racing the (optional) flush timer and cancellation.
async fn next_read<C: WsConnection>(
    conn: &mut C,
    cancel: &CancelToken,
    timer: Option<Duration>,
) -> ReadStep {
    let read = conn.read();
    let cancelled = cancel.cancelled();
    futures::pin_mut!(read, cancelled);

    match timer {
        None => match select(read, cancelled).await {
            Either::Left((result, _)) => classify_read(result),
            Either::Right(_) => ReadStep::Cancelled,
        },
        Some(delay) => {
            let sleep = crate::platform::sleep(delay);
            futures::pin_mut!(sleep);
            // Race the read against (cancellation, then flush timer).
            match select(read, select(cancelled, sleep)).await {
                Either::Left((result, _)) => classify_read(result),
                Either::Right((Either::Left(_), _)) => ReadStep::Cancelled,
                Either::Right((Either::Right(_), _)) => ReadStep::FlushTimer,
            }
        }
    }
}

/// Map a raw read result to a [`ReadStep`].
fn classify_read(result: core::result::Result<Option<WsMessage>, WsError>) -> ReadStep {
    match result {
        Ok(Some(message)) => ReadStep::Message(message),
        Ok(None) => ReadStep::Closed,
        Err(_) => ReadStep::Failed,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::super::event::Info;
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    // ---- Scripted transports ------------------------------------------------

    /// One programmed action a scripted connection yields from `read`.
    #[derive(Clone)]
    enum Action {
        Text(String),
        Binary(Vec<u8>),
        /// Wait this many milliseconds (paused-clock time) before the next
        /// action, modeling a paced event trickle.
        Delay(u64),
        Close,
        Fail,
    }

    /// A scripted session: what a single connection yields, in order.
    struct SessionScript {
        actions: VecDeque<Action>,
    }

    /// A scripted WebSocket transport: each dial pops the next session script and
    /// records the dialed URL. When scripts run out, a dial fails at the
    /// transport level (tests cancel before that matters).
    #[derive(Clone)]
    struct ScriptedWs {
        sessions: Rc<RefCell<VecDeque<SessionScript>>>,
        dialed: Rc<RefCell<Vec<String>>>,
    }

    impl ScriptedWs {
        fn new(sessions: Vec<Vec<Action>>) -> Self {
            ScriptedWs {
                sessions: Rc::new(RefCell::new(
                    sessions
                        .into_iter()
                        .map(|actions| SessionScript {
                            actions: actions.into(),
                        })
                        .collect(),
                )),
                dialed: Rc::new(RefCell::new(Vec::new())),
            }
        }
    }

    struct ScriptedConn {
        actions: VecDeque<Action>,
    }

    impl WsConnection for ScriptedConn {
        async fn read(&mut self) -> core::result::Result<Option<WsMessage>, WsError> {
            loop {
                match self.actions.pop_front() {
                    Some(Action::Text(s)) => return Ok(Some(WsMessage::Text(s.into_bytes()))),
                    Some(Action::Binary(b)) => return Ok(Some(WsMessage::Binary(b))),
                    Some(Action::Delay(ms)) => {
                        crate::platform::sleep(Duration::from_millis(ms)).await;
                    }
                    Some(Action::Close) | None => return Ok(None),
                    Some(Action::Fail) => return Err(WsError::new("scripted failure")),
                }
            }
        }

        async fn close(&mut self) {}
    }

    impl WsTransport for ScriptedWs {
        type Conn = ScriptedConn;

        async fn dial(
            &self,
            url: String,
            _subprotocol: &'static str,
        ) -> core::result::Result<Self::Conn, DialError> {
            self.dialed.borrow_mut().push(url);
            match self.sessions.borrow_mut().pop_front() {
                Some(script) => Ok(ScriptedConn {
                    actions: script.actions,
                }),
                None => Err(DialError::Transport("no more sessions".to_owned())),
            }
        }
    }

    /// A transport whose first dial(s) fail with a programmed [`DialError`],
    /// after which it defers to an inner scripted transport.
    struct DialFailingWs {
        failures: Rc<RefCell<VecDeque<DialError>>>,
        inner: ScriptedWs,
    }

    impl WsTransport for DialFailingWs {
        type Conn = ScriptedConn;

        async fn dial(
            &self,
            url: String,
            subprotocol: &'static str,
        ) -> core::result::Result<Self::Conn, DialError> {
            if let Some(err) = self.failures.borrow_mut().pop_front() {
                self.inner.dialed.borrow_mut().push(url);
                return Err(err);
            }
            self.inner.dial(url, subprotocol).await
        }
    }

    // ---- Dictionary sources -------------------------------------------------

    /// A dictionary source that returns programmed dictionaries in order.
    struct ScriptedDict {
        dicts: Rc<RefCell<VecDeque<Vec<u8>>>>,
        fetches: Rc<RefCell<u32>>,
    }

    impl ScriptedDict {
        fn new(dicts: Vec<Vec<u8>>) -> Self {
            ScriptedDict {
                dicts: Rc::new(RefCell::new(dicts.into())),
                fetches: Rc::new(RefCell::new(0)),
            }
        }
    }

    impl DictionarySource for ScriptedDict {
        async fn fetch(&self, _id: Option<u32>) -> Result<Vec<u8>> {
            *self.fetches.borrow_mut() += 1;
            match self.dicts.borrow_mut().pop_front() {
                Some(bytes) => Ok(bytes),
                None => Err(Error::Transport {
                    message: "no dictionary".to_owned(),
                    retryable: false,
                }),
            }
        }
    }

    /// A source that never yields a dictionary (compression-off tests).
    struct NoDict;

    impl DictionarySource for NoDict {
        async fn fetch(&self, _id: Option<u32>) -> Result<Vec<u8>> {
            Err(Error::Transport {
                message: "no dictionary".to_owned(),
                retryable: false,
            })
        }
    }

    /// A source that cancels the tail on its first fetch and then never
    /// completes, modeling a stalled fetch. If the engine did not race the
    /// dictionary fetch against cancellation, `run` would hang here.
    struct StallingDict {
        cancel: CancelToken,
        fetches: Rc<RefCell<u32>>,
    }

    impl DictionarySource for StallingDict {
        async fn fetch(&self, _id: Option<u32>) -> Result<Vec<u8>> {
            *self.fetches.borrow_mut() += 1;
            self.cancel.cancel();
            // Never resolves: the engine must abandon this via cancellation.
            core::future::pending::<Result<Vec<u8>>>().await
        }
    }

    /// Yields a valid dictionary on the first fetch, then cancels and stalls on
    /// the second — modeling a stalled rotation refetch. Proves the recovery
    /// path also races cancellation and stops rather than wedging.
    struct StallOnSecondFetch {
        first: RefCell<Option<Vec<u8>>>,
        cancel: CancelToken,
        fetches: Rc<RefCell<u32>>,
    }

    impl DictionarySource for StallOnSecondFetch {
        async fn fetch(&self, _id: Option<u32>) -> Result<Vec<u8>> {
            *self.fetches.borrow_mut() += 1;
            if let Some(bytes) = self.first.borrow_mut().take() {
                return Ok(bytes);
            }
            self.cancel.cancel();
            core::future::pending::<Result<Vec<u8>>>().await
        }
    }

    // ---- Sinks --------------------------------------------------------------

    /// A sink that records every item and cancels the tail once it has collected
    /// `stop_after` events (counting individual events across batches), or when a
    /// terminal error arrives.
    struct CollectingSink {
        items: Vec<core::result::Result<Delivery, Error>>,
        recoverables: Vec<Error>,
        event_count: usize,
        stop_after: usize,
        cancel: CancelToken,
    }

    impl CollectingSink {
        fn new(stop_after: usize, cancel: CancelToken) -> Self {
            CollectingSink {
                items: Vec::new(),
                recoverables: Vec::new(),
                event_count: 0,
                stop_after,
                cancel,
            }
        }

        /// The sequences delivered, in order, across all batches.
        fn seqs(&self) -> Vec<u64> {
            let mut out = Vec::new();
            for item in &self.items {
                if let Ok(Delivery::Batch(batch)) = item {
                    out.extend(batch.events().iter().map(|e| e.seq));
                }
            }
            out
        }

        fn infos(&self) -> Vec<&Info> {
            self.items
                .iter()
                .filter_map(|i| match i {
                    Ok(Delivery::Info(info)) => Some(info),
                    _ => None,
                })
                .collect()
        }

        fn error(&self) -> Option<&Error> {
            self.items.iter().find_map(|i| i.as_ref().err())
        }
    }

    impl DeliverySink for CollectingSink {
        async fn deliver(&mut self, item: core::result::Result<Delivery, Error>) -> bool {
            let mut stop = false;
            match &item {
                Ok(Delivery::Batch(batch)) => {
                    self.event_count += batch.len();
                    if self.event_count >= self.stop_after {
                        stop = true;
                    }
                }
                Err(_) => stop = true,
                _ => {}
            }
            self.items.push(item);
            if stop {
                self.cancel.cancel();
                return false;
            }
            true
        }

        async fn recoverable(&mut self, error: Error) -> bool {
            self.recoverables.push(error);
            true
        }
    }

    /// A sink that reports the consumer has gone away on its first delivery
    /// (returning `false`) but never cancels the token — isolating the tail's
    /// response to the sink's own stop signal from cancellation.
    struct StopImmediatelySink {
        items: Vec<core::result::Result<Delivery, Error>>,
    }

    impl DeliverySink for StopImmediatelySink {
        async fn deliver(&mut self, item: core::result::Result<Delivery, Error>) -> bool {
            self.items.push(item);
            false
        }

        async fn recoverable(&mut self, _error: Error) -> bool {
            false
        }
    }

    // ---- Frame builders -----------------------------------------------------

    const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    const TIME: &str = "2024-01-01T00:00:00.000000Z";
    const REV: &str = "3l3qo2vutsw2b";
    const RKEY: &str = "3l3qo2vuowo2b";

    fn commit_text(seq: u64, collection: &str) -> String {
        serde_json::json!({
            "$type": "message",
            "payload": {
                "$type": "network.bsky.jetstream.subscribeEvents#commit",
                "seq": seq,
                "did": DID,
                "time": TIME,
                "operation": "delete",
                "collection": collection,
                "rkey": RKEY,
                "rev": REV,
            }
        })
        .to_string()
    }

    fn info_text(name: &str) -> String {
        serde_json::json!({
            "$type": "message",
            "payload": {
                "$type": "network.bsky.jetstream.subscribeEvents#info",
                "name": name,
                "message": "clamped",
            }
        })
        .to_string()
    }

    fn error_text(name: &str) -> String {
        serde_json::json!({"$type": "error", "error": name, "message": "x"}).to_string()
    }

    fn live_config() -> LiveConfig {
        // No compression by default in these tests; small flush delay.
        let mut config = LiveConfig::new("jetstream.test", true);
        config.compression = false;
        config
    }

    async fn run_scripted(
        sessions: Vec<Vec<Action>>,
        config: LiveConfig,
        stop_after: usize,
    ) -> (CollectingSink, ScriptedWs) {
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(sessions);
        let consumer = LiveConsumer::new(ws.clone(), NoDict, config, cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(stop_after, cancel);
        consumer.run(&mut sink).await.unwrap();
        (sink, ws)
    }

    // ---- Tests --------------------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn delivers_ordered_events_and_flushes_partial_batch() {
        let (sink, _ws) = run_scripted(
            vec![vec![
                Action::Text(commit_text(1, "app.bsky.feed.post")),
                Action::Text(commit_text(2, "app.bsky.feed.post")),
                Action::Text(commit_text(3, "app.bsky.feed.post")),
            ]],
            live_config(),
            3,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1, 2, 3]);
    }

    #[tokio::test(start_paused = true)]
    async fn deduplicates_replayed_events_across_reconnect() {
        // Session 1 delivers 1..3 then drops; session 2 replays 1..3 (inclusive
        // server replay) and adds 4..6. The tail must emit each seq once.
        let (sink, ws) = run_scripted(
            vec![
                vec![
                    Action::Text(commit_text(1, "app.bsky.feed.post")),
                    Action::Text(commit_text(2, "app.bsky.feed.post")),
                    Action::Text(commit_text(3, "app.bsky.feed.post")),
                    Action::Close,
                ],
                vec![
                    Action::Text(commit_text(1, "app.bsky.feed.post")),
                    Action::Text(commit_text(2, "app.bsky.feed.post")),
                    Action::Text(commit_text(3, "app.bsky.feed.post")),
                    Action::Text(commit_text(4, "app.bsky.feed.post")),
                    Action::Text(commit_text(5, "app.bsky.feed.post")),
                    Action::Text(commit_text(6, "app.bsky.feed.post")),
                ],
            ],
            live_config(),
            6,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1, 2, 3, 4, 5, 6]);
        // The reconnect resumed from the last processed seq (3).
        let second = &ws.dialed.borrow()[1];
        assert!(second.contains("cursor=3"), "second dial URL: {second}");
    }

    #[tokio::test(start_paused = true)]
    async fn tolerates_sequence_gaps() {
        let (sink, _ws) = run_scripted(
            vec![vec![
                Action::Text(commit_text(10, "app.bsky.feed.post")),
                Action::Text(commit_text(25, "app.bsky.feed.post")),
                Action::Text(commit_text(9000, "app.bsky.feed.post")),
            ]],
            live_config(),
            3,
        )
        .await;
        assert_eq!(sink.seqs(), vec![10, 25, 9000]);
    }

    #[tokio::test(start_paused = true)]
    async fn reconnects_after_dirty_disconnect() {
        let (sink, ws) = run_scripted(
            vec![
                vec![
                    Action::Text(commit_text(1, "app.bsky.feed.post")),
                    Action::Fail,
                ],
                vec![Action::Text(commit_text(2, "app.bsky.feed.post"))],
            ],
            live_config(),
            2,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1, 2]);
        assert_eq!(ws.dialed.borrow().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn info_frame_is_delivered_and_does_not_advance_cursor() {
        let (sink, _ws) = run_scripted(
            vec![vec![
                Action::Text(info_text("OutdatedCursor")),
                Action::Text(commit_text(1, "app.bsky.feed.post")),
            ]],
            live_config(),
            1,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1]);
        assert_eq!(sink.infos().len(), 1);
        assert_eq!(sink.infos()[0].name, "OutdatedCursor");
    }

    #[tokio::test(start_paused = true)]
    async fn future_cursor_starts_at_tip_without_cursor_param() {
        let config = live_config();
        let (_sink, ws) = run_scripted(
            vec![vec![Action::Text(commit_text(1, "app.bsky.feed.post"))]],
            config,
            1,
        )
        .await;
        let first = &ws.dialed.borrow()[0];
        assert!(
            !first.contains("cursor="),
            "tip start must omit cursor: {first}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn resume_cursor_is_sent_and_resume_is_exclusive() {
        // A sequence resume is exclusive, as in Go's WithLiveCursor: the wire
        // cursor is 5 (the server replays 5 inclusively), and the client
        // deduplicates 5 so delivery resumes at 6 — a persisted last_cursor can
        // be passed back verbatim without re-delivering its event.
        let mut config = live_config();
        config.cursor = LiveCursor::Resume(Cursor::Seq(5));
        let (sink, ws) = run_scripted(
            vec![vec![
                Action::Text(commit_text(5, "app.bsky.feed.post")),
                Action::Text(commit_text(6, "app.bsky.feed.post")),
            ]],
            config,
            1,
        )
        .await;
        assert_eq!(sink.seqs(), vec![6]);
        let first = &ws.dialed.borrow()[0];
        assert!(first.contains("cursor=5"), "resume dial URL: {first}");
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_frame_is_reported_recoverable_not_fatal() {
        // A commit with a non-positive seq is a per-frame malformed event: it is
        // surfaced as an ordered recoverable error (never silently dropped, as
        // the Go client's emit(nil, err) contract requires), its valid siblings
        // still flow on the same connection, and the cursor is unaffected.
        let bad = serde_json::json!({
            "$type": "message",
            "payload": {
                "$type": "network.bsky.jetstream.subscribeEvents#commit",
                "seq": 0, "did": DID, "time": TIME, "operation": "delete",
                "collection": "app.bsky.feed.post", "rkey": RKEY, "rev": REV,
            }
        })
        .to_string();
        let (sink, ws) = run_scripted(
            vec![vec![
                Action::Text(commit_text(1, "app.bsky.feed.post")),
                Action::Text(bad),
                Action::Text(commit_text(2, "app.bsky.feed.post")),
            ]],
            live_config(),
            2,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1, 2]);
        assert!(sink.error().is_none());
        assert_eq!(sink.recoverables.len(), 1, "the bad frame is reported");
        assert!(matches!(sink.recoverables[0], Error::MalformedEvent(_)));
        // The connection was kept: one dial served all three frames.
        assert_eq!(ws.dialed.borrow().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn flush_delay_is_a_maximum_not_a_debounce() {
        // Regression: the partial-batch flush timer must anchor at the first
        // buffered event, not re-arm per message — a steady trickle arriving
        // faster than the delay must still flush within the delay (Go's
        // free-running flush ticker), never accumulate until max_batch.
        let mut config = live_config();
        config.flush_delay = Duration::from_millis(20);
        config.max_batch = 100;
        let (sink, _ws) = run_scripted(
            vec![vec![
                Action::Text(commit_text(1, "app.bsky.feed.post")),
                Action::Delay(15),
                Action::Text(commit_text(2, "app.bsky.feed.post")),
                Action::Delay(15),
                Action::Text(commit_text(3, "app.bsky.feed.post")),
                Action::Delay(15),
                Action::Text(commit_text(4, "app.bsky.feed.post")),
                Action::Delay(200),
            ]],
            config,
            4,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1, 2, 3, 4]);
        // The first flush happened at the 20 ms deadline with the events
        // buffered by then — not one giant batch after the trickle ended.
        let batches: Vec<usize> = sink
            .items
            .iter()
            .filter_map(|i| match i {
                Ok(Delivery::Batch(b)) => Some(b.len()),
                _ => None,
            })
            .collect();
        assert!(
            batches.len() >= 2,
            "a sub-delay trickle must flush more than once: {batches:?}"
        );
        assert!(
            batches[0] < 4,
            "the first batch must not hold the whole trickle: {batches:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_is_reported_as_a_recoverable_error() {
        // Every non-terminal session end is reported once before the redial,
        // matching Go's "live tail reconnecting" emit.
        let (sink, ws) = run_scripted(
            vec![
                vec![
                    Action::Text(commit_text(1, "app.bsky.feed.post")),
                    Action::Close,
                ],
                vec![Action::Text(commit_text(2, "app.bsky.feed.post"))],
            ],
            live_config(),
            2,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1, 2]);
        assert_eq!(ws.dialed.borrow().len(), 2);
        assert_eq!(sink.recoverables.len(), 1, "one reconnect notice");
        assert!(matches!(
            sink.recoverables[0],
            Error::Transport {
                retryable: true,
                ..
            }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn non_v2_frame_is_fatal() {
        // A frame with no envelope $type looks like a legacy v1 endpoint.
        let (sink, _ws) = run_scripted(
            vec![vec![Action::Text(
                r#"{"seq":1,"kind":"commit"}"#.to_owned(),
            )]],
            live_config(),
            10,
        )
        .await;
        assert!(matches!(sink.error(), Some(Error::InvalidFrame(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn cursor_too_old_is_fatal_on_pure_live() {
        let (sink, _ws) = run_scripted(
            vec![vec![Action::Text(error_text("CursorTooOld"))]],
            live_config(),
            10,
        )
        .await;
        match sink.error() {
            Some(Error::Protocol { name, .. }) => assert_eq!(name, "CursorTooOld"),
            other => panic!("expected CursorTooOld, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn consumer_too_slow_reconnects() {
        let (sink, ws) = run_scripted(
            vec![
                vec![
                    Action::Text(commit_text(1, "app.bsky.feed.post")),
                    Action::Text(error_text("ConsumerTooSlow")),
                ],
                vec![Action::Text(commit_text(2, "app.bsky.feed.post"))],
            ],
            live_config(),
            2,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1, 2]);
        assert!(sink.error().is_none());
        assert_eq!(ws.dialed.borrow().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn filter_is_applied_after_decode() {
        let mut config = live_config();
        config.filter = Filter::new().collection("app.bsky.feed.post").unwrap();
        let (sink, ws) = run_scripted(
            vec![vec![
                Action::Text(commit_text(1, "app.bsky.feed.post")),
                Action::Text(commit_text(2, "app.bsky.feed.like")),
                Action::Text(commit_text(3, "app.bsky.feed.post")),
            ]],
            config,
            2,
        )
        .await;
        // seq 2 is filtered out but still advances the cursor.
        assert_eq!(sink.seqs(), vec![1, 3]);
        // The filter rode along on the query.
        let first = &ws.dialed.borrow()[0];
        assert!(first.contains("collections=app.bsky.feed.post"), "{first}");
    }

    #[tokio::test(start_paused = true)]
    async fn pre_upgrade_http_error_is_parsed() {
        let cancel = CancelToken::new();
        let failures: VecDeque<DialError> = vec![DialError::Http {
            status: 400,
            body: br#"{"error":"CursorTooOld","message":"too far back"}"#.to_vec(),
        }]
        .into();
        let inner = ScriptedWs::new(vec![vec![Action::Text(commit_text(
            1,
            "app.bsky.feed.post",
        ))]]);
        let ws = DialFailingWs {
            failures: Rc::new(RefCell::new(failures)),
            inner,
        };
        let consumer = LiveConsumer::new(ws, NoDict, live_config(), cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(10, cancel);
        consumer.run(&mut sink).await.unwrap();
        match sink.error() {
            Some(Error::Protocol { name, .. }) => assert_eq!(name, "CursorTooOld"),
            other => panic!("expected CursorTooOld, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unsupported_subprotocol_is_fatal() {
        let cancel = CancelToken::new();
        let failures: VecDeque<DialError> =
            vec![DialError::Subprotocol("something-else".to_owned())].into();
        let inner = ScriptedWs::new(vec![]);
        let ws = DialFailingWs {
            failures: Rc::new(RefCell::new(failures)),
            inner,
        };
        let consumer = LiveConsumer::new(ws, NoDict, live_config(), cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(10, cancel);
        consumer.run(&mut sink).await.unwrap();
        assert!(matches!(sink.error(), Some(Error::Capability(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_stops_cleanly_flushing_partial_batch() {
        // The tail keeps a partial batch (below max_batch) that only flushes on
        // the timer; cancel after the first event via the sink's stop_after.
        let (sink, _ws) = run_scripted(
            vec![vec![Action::Text(commit_text(1, "app.bsky.feed.post"))]],
            live_config(),
            1,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1]);
    }

    #[tokio::test(start_paused = true)]
    async fn full_batch_flushes_at_max() {
        let mut config = live_config();
        config.max_batch = 2;
        let (sink, _ws) = run_scripted(
            vec![vec![
                Action::Text(commit_text(1, "app.bsky.feed.post")),
                Action::Text(commit_text(2, "app.bsky.feed.post")),
                Action::Text(commit_text(3, "app.bsky.feed.post")),
                Action::Text(commit_text(4, "app.bsky.feed.post")),
            ]],
            config,
            4,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1, 2, 3, 4]);
        // Two full batches of two.
        let batch_sizes: Vec<usize> = sink
            .items
            .iter()
            .filter_map(|i| match i {
                Ok(Delivery::Batch(b)) => Some(b.len()),
                _ => None,
            })
            .collect();
        assert_eq!(batch_sizes, vec![2, 2]);
    }

    // ---- Compression / dictionary tests ------------------------------------

    /// Train one structured zstd dictionary on a varied commit corpus. Training
    /// needs a real, multi-sample corpus; a single tiny sample makes ZDICT fail
    /// or emit an unusable dictionary, so we synthesize a few hundred distinct
    /// commit records.
    fn train_base_dict() -> Vec<u8> {
        let mut data = Vec::new();
        let mut sizes = Vec::new();
        let collections = [
            "app.bsky.feed.post",
            "app.bsky.feed.like",
            "app.bsky.graph.follow",
            "app.bsky.feed.repost",
        ];
        for i in 0..512u64 {
            let text = commit_text(i, collections[(i as usize) % collections.len()]);
            sizes.push(text.len());
            data.extend_from_slice(text.as_bytes());
        }
        // `from_continuous` requires the sample sizes to sum to the buffer len.
        assert_eq!(sizes.iter().sum::<usize>(), data.len());
        zstd::dict::from_continuous(&data, &sizes, 8 * 1024).expect("train dictionary")
    }

    /// Overwrite the dictionary ID in a structured dictionary's header (the 4
    /// little-endian bytes at offset 4, per RFC 8878 §5). This lets a test mint
    /// dictionaries with deterministic, distinct IDs from one trained base,
    /// which is what the rotation path keys on.
    fn dict_with_id(base: &[u8], id: u32) -> Vec<u8> {
        let mut dict = base.to_vec();
        dict[4..8].copy_from_slice(&id.to_le_bytes());
        // Sanity: the patched header parses back to the ID we set.
        assert_eq!(parse_dictionary_id(&dict).unwrap(), id);
        dict
    }

    /// Compress one commit as a single dictionary-keyed zstd frame. zstd reads
    /// the dictionary's own ID and stamps it into the frame header, so the tail's
    /// decode (with the same dictionary) round-trips.
    fn frame_for(dict: &[u8], seq: u64) -> Vec<u8> {
        let text = commit_text(seq, "app.bsky.feed.post");
        zstd::bulk::Compressor::with_dictionary(3, dict)
            .expect("compressor")
            .compress(text.as_bytes())
            .expect("compress with dict")
    }

    /// Build a structured dictionary (with a `seq`-derived, non-zero ID) and a
    /// matching dictionary-compressed frame, so the binary decode path is
    /// exercised end to end. Distinct `seq` values yield distinct dictionary IDs,
    /// which the rotation test relies on.
    fn make_dict_and_frame(seq: u64) -> (Vec<u8>, Vec<u8>) {
        let dict = dict_with_id(&train_base_dict(), 0x1000_0000 + seq as u32);
        let frame = frame_for(&dict, seq);
        (dict, frame)
    }

    #[tokio::test(start_paused = true)]
    async fn decodes_dictionary_compressed_binary_frames() {
        let (dict, frame) = make_dict_and_frame(1);
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![vec![Action::Binary(frame)]]);
        let dict_src = ScriptedDict::new(vec![dict]);
        let mut config = LiveConfig::new("jetstream.test", true);
        config.compression = true;
        let consumer = LiveConsumer::new(ws.clone(), dict_src, config, cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(1, cancel);
        consumer.run(&mut sink).await.unwrap();
        assert_eq!(sink.seqs(), vec![1]);
        // The dial advertised the dictionary ID.
        let first = &ws.dialed.borrow()[0];
        assert!(first.contains("zstdDictionary="), "{first}");
    }

    #[tokio::test(start_paused = true)]
    async fn dictionary_rotation_refetches_and_reconnects() {
        let (dict1, _frame1) = make_dict_and_frame(1);
        let (dict2, frame2) = make_dict_and_frame(2);
        // The rotation recovery only adopts a refetched dictionary whose ID
        // differs from the rejected one, so the two dictionaries must have
        // distinct IDs for this test to exercise adoption rather than degrade.
        assert_ne!(
            parse_dictionary_id(&dict1).unwrap(),
            parse_dictionary_id(&dict2).unwrap()
        );
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![
            vec![Action::Text(error_text("UnknownZstdDictionary"))],
            vec![Action::Binary(frame2)],
        ]);
        let dict_src = ScriptedDict::new(vec![dict1, dict2]);
        let fetches = dict_src.fetches.clone();
        let mut config = LiveConfig::new("jetstream.test", true);
        config.compression = true;
        let consumer = LiveConsumer::new(ws.clone(), dict_src, config, cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(1, cancel);
        consumer.run(&mut sink).await.unwrap();
        assert_eq!(sink.seqs(), vec![2]);
        assert!(sink.error().is_none());
        // Two dials (initial + after rotation), two dictionary fetches.
        assert_eq!(ws.dialed.borrow().len(), 2);
        assert_eq!(*fetches.borrow(), 2);
        // The rotation was surfaced as an ordered recoverable error.
        assert_eq!(sink.recoverables.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn dictionary_rotation_redial_is_backoff_paced() {
        // Regression: a dictionary rotation must redial after the current
        // backoff (which keeps doubling — a rotation is not progress), matching
        // Go, whose loop sleeps unconditionally after refreshDict. A zero-delay
        // redial would hammer a misconfigured fleet that keeps rejecting IDs.
        let (dict1, _f1) = make_dict_and_frame(1);
        let (dict2, _f2) = make_dict_and_frame(2);
        let (dict3, frame3) = make_dict_and_frame(3);
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![
            vec![Action::Text(error_text("UnknownZstdDictionary"))],
            vec![Action::Text(error_text("UnknownZstdDictionary"))],
            vec![Action::Binary(frame3)],
        ]);
        let dict_src = ScriptedDict::new(vec![dict1, dict2, dict3]);
        let mut config = LiveConfig::new("jetstream.test", true);
        config.compression = true;
        config.backoff = LiveBackoff {
            base_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(30),
        };
        let consumer = LiveConsumer::new(ws.clone(), dict_src, config, cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(1, cancel);
        let started = tokio::time::Instant::now();
        consumer.run(&mut sink).await.unwrap();
        assert_eq!(sink.seqs(), vec![3]);
        assert_eq!(ws.dialed.borrow().len(), 3);
        // Two rotations: the first waits the 100 ms base, the second the
        // doubled 200 ms — at least 300 ms of pacing in total.
        assert!(
            started.elapsed() >= Duration::from_millis(300),
            "rotation redials must be backoff-paced, elapsed {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dictionary_fetch_failure_degrades_to_uncompressed() {
        // Compression on, but the dictionary source yields nothing: the tail
        // must connect uncompressed and still deliver text frames.
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![vec![Action::Text(commit_text(
            1,
            "app.bsky.feed.post",
        ))]]);
        let mut config = LiveConfig::new("jetstream.test", true);
        config.compression = true;
        let consumer = LiveConsumer::new(ws.clone(), NoDict, config, cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(1, cancel);
        consumer.run(&mut sink).await.unwrap();
        assert_eq!(sink.seqs(), vec![1]);
        let first = &ws.dialed.borrow()[0];
        assert!(!first.contains("zstdDictionary="), "{first}");
    }

    #[tokio::test(start_paused = true)]
    async fn stray_binary_ignored_on_uncompressed_connection() {
        let (sink, _ws) = run_scripted(
            vec![vec![
                Action::Binary(vec![1, 2, 3, 4]),
                Action::Text(commit_text(1, "app.bsky.feed.post")),
            ]],
            live_config(),
            1,
        )
        .await;
        assert_eq!(sink.seqs(), vec![1]);
        assert!(sink.error().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn corrupt_binary_after_upgrade_is_reported_and_connection_kept() {
        // A zstd frame that fails to decode is surfaced as an ordered
        // recoverable error and the connection is *kept*, matching Go, where a
        // DecodeAll failure is emitted per frame without dropping the tail.
        let (dict, _frame) = make_dict_and_frame(1);
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![vec![
            Action::Binary(vec![0xFF, 0xFF, 0xFF, 0xFF]),
            Action::Text(commit_text(1, "app.bsky.feed.post")),
        ]]);
        let dict_src = ScriptedDict::new(vec![dict]);
        let mut config = LiveConfig::new("jetstream.test", true);
        config.compression = true;
        let consumer = LiveConsumer::new(ws.clone(), dict_src, config, cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(1, cancel);
        consumer.run(&mut sink).await.unwrap();
        assert_eq!(sink.seqs(), vec![1]);
        // One dial: the corrupt frame did not tear down the connection.
        assert_eq!(ws.dialed.borrow().len(), 1);
        assert_eq!(sink.recoverables.len(), 1);
        assert!(matches!(sink.recoverables[0], Error::Compression(_)));
    }

    // ---- Pure-function tests ------------------------------------------------

    #[test]
    fn subscribe_url_has_repeated_params_and_no_max_message_size() {
        let filter = Filter::new()
            .kinds([Kind::Commit, Kind::Identity])
            .did(DID)
            .unwrap()
            .collection("app.bsky.feed.post")
            .unwrap();
        let url = subscribe_url("jetstream.test", true, &filter, Some(42), Some(7)).unwrap();
        assert!(
            url.starts_with("wss://jetstream.test/xrpc/network.bsky.jetstream.subscribeEvents?")
        );
        // Inspect decoded query pairs so the assertions hold regardless of the
        // percent-encoding `application/x-www-form-urlencoded` applies to a DID's
        // colons — the server decodes it back to the raw value.
        let parsed = url::Url::parse(&url).unwrap();
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let has = |k: &str, v: &str| pairs.iter().any(|(pk, pv)| pk == k && pv == v);
        assert!(has("kinds", "commit"));
        assert!(has("kinds", "identity"));
        assert!(has("dids", DID));
        assert!(has("collections", "app.bsky.feed.post"));
        assert!(has("cursor", "42"));
        assert!(has("zstdDictionary", "7"));
        assert!(pairs.iter().all(|(k, _)| k != "maxMessageSizeBytes"));
    }

    #[test]
    fn insecure_scheme_uses_ws() {
        let url = subscribe_url("localhost:3000", false, &Filter::new(), None, None).unwrap();
        assert!(url.starts_with("ws://localhost:3000/"));
        assert!(!url.contains("cursor="));
    }

    /// Regression (R-589dd4): `subscribe_url` is the dial boundary and must
    /// canonicalize the host, not merely accept it. A URL-shaped host must not
    /// leak a scheme/path into the dialed authority, and a userinfo host — which
    /// could redirect the dial to a different origin than the leading label
    /// suggests — must be rejected outright.
    #[test]
    fn subscribe_url_canonicalizes_the_dialed_authority() {
        // A redundant scheme and path are stripped: the dialed authority is the
        // bare host, not `wss://wss://.../xrpc/foo/...`. A non-default port is used
        // so the assertion is meaningful (the `url` crate elides the default 443).
        let url = subscribe_url(
            "wss://jetstream.test:8443/xrpc/foo",
            true,
            &Filter::new(),
            None,
            None,
        )
        .expect("bare authority after normalization");
        let parsed = url::Url::parse(&url).expect("valid url");
        assert_eq!(parsed.host_str(), Some("jetstream.test"));
        assert_eq!(parsed.port(), Some(8443));
        assert_eq!(
            parsed.path(),
            "/xrpc/network.bsky.jetstream.subscribeEvents"
        );

        // Userinfo and whitespace are rejected rather than dialed.
        assert!(matches!(
            subscribe_url(
                "trusted.example@attacker.example",
                true,
                &Filter::new(),
                None,
                None
            ),
            Err(Error::InvalidConfig(_))
        ));
        assert!(matches!(
            subscribe_url(
                "jetstream.test evil.example",
                true,
                &Filter::new(),
                None,
                None
            ),
            Err(Error::InvalidConfig(_))
        ));
    }

    /// Regression (R-589dd4): the dictionary fetch boundary canonicalizes its
    /// host the same way, since `HttpDictionarySource::new` is infallible and
    /// stores the host verbatim.
    #[test]
    fn dictionary_url_canonicalizes_the_fetched_authority() {
        let url = dictionary_url("https://archive.example/path", true, Some(7))
            .expect("bare authority after normalization");
        let parsed = url::Url::parse(&url).expect("valid url");
        assert_eq!(parsed.host_str(), Some("archive.example"));
        assert_eq!(
            parsed.path(),
            "/xrpc/network.bsky.jetstream.getZstdDictionary"
        );
        assert!(parsed.query_pairs().any(|(k, v)| k == "id" && v == "7"));

        assert!(matches!(
            dictionary_url("trusted.example@attacker.example", true, None),
            Err(Error::InvalidConfig(_))
        ));
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let backoff = LiveBackoff::default();
        assert_eq!(backoff.delay(0), Duration::from_millis(250));
        assert_eq!(backoff.delay(1), Duration::from_millis(500));
        assert_eq!(backoff.delay(2), Duration::from_secs(1));
        assert_eq!(backoff.delay(100), Duration::from_secs(30));
    }

    #[test]
    fn initial_last_seq_makes_resume_exclusive() {
        // The dedup mark equals the resume sequence, so the resumed-from event
        // itself is never re-delivered (Go's dedupFloor = cursor).
        assert_eq!(initial_last_seq(&LiveCursor::Tip), 0);
        assert_eq!(initial_last_seq(&LiveCursor::Resume(Cursor::Seq(5))), 5);
        assert_eq!(initial_last_seq(&LiveCursor::Resume(Cursor::Seq(0))), 0);
        assert_eq!(
            initial_last_seq(&LiveCursor::Resume(Cursor::Timestamp(999))),
            0
        );
    }

    #[test]
    fn config_validation_rejects_bad_values() {
        let mut config = LiveConfig::new("jetstream.test", true);
        config.max_batch = 0;
        assert!(config.validate().is_err());
        let mut config = LiveConfig::new("", true);
        config.max_batch = 1;
        assert!(config.validate().is_err());
        // A URL-shaped authority is rejected before any live I/O: userinfo could
        // otherwise point the WebSocket dial at a different host than the leading
        // label suggests. Empty is already covered above.
        let config = LiveConfig::new("trusted.example@attacker.example", true);
        assert!(config.validate().is_err());
        // Whitespace inside the authority is not a valid host.
        let config = LiveConfig::new("jetstream.test evil.example", true);
        assert!(config.validate().is_err());
        // A bare authority (optionally with a port) validates.
        let config = LiveConfig::new("jetstream.test:443", true);
        assert!(config.validate().is_ok());
    }

    // ---- Regression tests ---------------------------------------------------

    #[tokio::test(start_paused = true)]
    async fn invalid_request_is_fatal_not_reconnect_loop() {
        // Regression: a malformed-request error is permanent — retrying replays
        // the same rejection forever. The tail must deliver it as terminal and
        // stop after a single dial rather than reconnect indefinitely.
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![vec![Action::Text(error_text("InvalidRequest"))]]);
        let consumer =
            LiveConsumer::new(ws.clone(), NoDict, live_config(), cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(10, cancel);
        consumer.run(&mut sink).await.unwrap();
        match sink.error() {
            Some(Error::Protocol { name, .. }) => assert_eq!(name, "InvalidRequest"),
            other => panic!("expected InvalidRequest, got {other:?}"),
        }
        assert_eq!(ws.dialed.borrow().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn consumer_gone_on_disconnect_stops_without_reconnect() {
        // Regression: the pending batch flushes on the dirty-disconnect path;
        // if the sink reports the consumer has gone away, the tail must stop
        // rather than reconnect. A second session is scripted so a wrongful
        // reconnect would show up as a second dial.
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![
            vec![
                Action::Text(commit_text(1, "app.bsky.feed.post")),
                Action::Fail,
            ],
            vec![Action::Text(commit_text(2, "app.bsky.feed.post"))],
        ]);
        let consumer = LiveConsumer::new(ws.clone(), NoDict, live_config(), cancel).unwrap();
        let mut sink = StopImmediatelySink { items: Vec::new() };
        consumer.run(&mut sink).await.unwrap();
        // Exactly one dial: the tail stopped on the sink's signal, no reconnect.
        assert_eq!(ws.dialed.borrow().len(), 1);
        // The pending batch was flushed before stopping.
        assert_eq!(sink.items.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn oversized_text_frame_is_bounded_by_read_limit() {
        // Regression: a custom transport could deliver a text frame larger than
        // the read limit; decode must reject it (stream error → reconnect)
        // rather than parse an unbounded buffer. Whitespace padding keeps the
        // JSON valid, so the size guard — not a parse failure — is what rejects
        // it. The tail then reconnects and delivers the in-bounds frame.
        let base = commit_text(1, "app.bsky.feed.post");
        let padded = format!("{{{}{}", " ".repeat(4096), &base[1..]);
        assert!(padded.len() > 1024);
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![
            vec![Action::Text(padded)],
            vec![Action::Text(commit_text(2, "app.bsky.feed.post"))],
        ]);
        let mut config = live_config();
        config.read_limit = 1024;
        let consumer = LiveConsumer::new(ws.clone(), NoDict, config, cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(1, cancel);
        consumer.run(&mut sink).await.unwrap();
        assert_eq!(sink.seqs(), vec![2]);
        assert_eq!(ws.dialed.borrow().len(), 2);
        assert!(sink.error().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_during_initial_dict_fetch_stops_without_dialing() {
        // Regression: a stalled initial dictionary fetch must not wedge
        // shutdown. The fetch cancels the token then never completes; the engine
        // must race it against cancellation, return cleanly, and never dial.
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![vec![Action::Text(commit_text(
            1,
            "app.bsky.feed.post",
        ))]]);
        let fetches = Rc::new(RefCell::new(0u32));
        let dict = StallingDict {
            cancel: cancel.clone(),
            fetches: fetches.clone(),
        };
        let mut config = LiveConfig::new("jetstream.test", true);
        config.compression = true;
        let consumer = LiveConsumer::new(ws.clone(), dict, config, cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(10, cancel);
        consumer.run(&mut sink).await.unwrap();
        assert_eq!(*fetches.borrow(), 1);
        assert!(ws.dialed.borrow().is_empty(), "must not dial after cancel");
        assert!(sink.items.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_during_rotation_refetch_stops() {
        // Regression: a stalled dictionary *rotation* refetch must not wedge the
        // session. The initial fetch succeeds and the tail dials; a mid-session
        // UnknownZstdDictionary triggers recovery, whose refetch cancels and
        // stalls. The engine must race it and stop rather than hang or reconnect.
        let (dict1, _frame1) = make_dict_and_frame(1);
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![vec![Action::Text(error_text(
            "UnknownZstdDictionary",
        ))]]);
        let fetches = Rc::new(RefCell::new(0u32));
        let dict = StallOnSecondFetch {
            first: RefCell::new(Some(dict1)),
            cancel: cancel.clone(),
            fetches: fetches.clone(),
        };
        let mut config = LiveConfig::new("jetstream.test", true);
        config.compression = true;
        let consumer = LiveConsumer::new(ws.clone(), dict, config, cancel.clone()).unwrap();
        let mut sink = CollectingSink::new(10, cancel);
        consumer.run(&mut sink).await.unwrap();
        // Initial fetch + stalled rotation refetch; a single dial, no reconnect.
        assert_eq!(*fetches.borrow(), 2);
        assert_eq!(ws.dialed.borrow().len(), 1);
        assert!(sink.error().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn consumer_gone_on_stream_error_stops_without_reconnect() {
        // Regression: the stream-error flush must honor the sink's consumer-gone
        // signal and stop, not reconnect. An oversized text frame (bounded by
        // read_limit) yields the stream error after an event is already batched.
        let base = commit_text(1, "app.bsky.feed.post");
        let padded = format!("{{{}{}", " ".repeat(4096), &base[1..]);
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![
            vec![
                Action::Text(commit_text(1, "app.bsky.feed.post")),
                Action::Text(padded),
            ],
            vec![Action::Text(commit_text(2, "app.bsky.feed.post"))],
        ]);
        let mut config = live_config();
        config.read_limit = 1024;
        let consumer = LiveConsumer::new(ws.clone(), NoDict, config, cancel).unwrap();
        let mut sink = StopImmediatelySink { items: Vec::new() };
        consumer.run(&mut sink).await.unwrap();
        // The batch [1] flushed, the sink reported gone, the tail stopped: one dial.
        assert_eq!(ws.dialed.borrow().len(), 1);
        assert_eq!(sink.items.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn consumer_gone_on_protocol_error_stops_without_reconnect() {
        // Regression: a reconnectable protocol error still flushes the pending
        // batch; if the sink reports the consumer is gone, the tail must stop
        // rather than reconnect.
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![
            vec![
                Action::Text(commit_text(1, "app.bsky.feed.post")),
                Action::Text(error_text("ConsumerTooSlow")),
            ],
            vec![Action::Text(commit_text(2, "app.bsky.feed.post"))],
        ]);
        let consumer = LiveConsumer::new(ws.clone(), NoDict, live_config(), cancel).unwrap();
        let mut sink = StopImmediatelySink { items: Vec::new() };
        consumer.run(&mut sink).await.unwrap();
        assert_eq!(ws.dialed.borrow().len(), 1);
        assert_eq!(sink.items.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn consumer_gone_on_dict_rotation_stops_before_refetch() {
        // Regression: when the consumer is gone, the dictionary-rotation path
        // must stop before refetching — no wasted fetch, no reconnect.
        let (dict1, _frame1) = make_dict_and_frame(1);
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![vec![
            Action::Text(commit_text(1, "app.bsky.feed.post")),
            Action::Text(error_text("UnknownZstdDictionary")),
        ]]);
        let dict_src = ScriptedDict::new(vec![dict1]);
        let fetches = dict_src.fetches.clone();
        let mut config = LiveConfig::new("jetstream.test", true);
        config.compression = true;
        let consumer = LiveConsumer::new(ws.clone(), dict_src, config, cancel).unwrap();
        let mut sink = StopImmediatelySink { items: Vec::new() };
        consumer.run(&mut sink).await.unwrap();
        // Only the initial dictionary fetch happened; no rotation refetch.
        assert_eq!(*fetches.borrow(), 1);
        assert_eq!(ws.dialed.borrow().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn consumer_gone_on_fatal_error_is_not_delivered_to() {
        // Regression: the fatal-error path flushes the pending batch and then
        // delivers the terminal error, but must not call the sink again once the
        // flush reports the consumer is gone (DeliverySink contract). A non-v2
        // frame after a batched event drives the fatal path.
        let cancel = CancelToken::new();
        let ws = ScriptedWs::new(vec![vec![
            Action::Text(commit_text(1, "app.bsky.feed.post")),
            Action::Text(r#"{"seq":1,"kind":"commit"}"#.to_owned()),
        ]]);
        let consumer = LiveConsumer::new(ws.clone(), NoDict, live_config(), cancel).unwrap();
        let mut sink = StopImmediatelySink { items: Vec::new() };
        consumer.run(&mut sink).await.unwrap();
        // Only the batch flush reached the sink; the terminal Err was withheld
        // because the consumer had already gone away.
        assert_eq!(sink.items.len(), 1);
        assert_eq!(ws.dialed.borrow().len(), 1);
    }

    use super::super::filter::Kind;
}

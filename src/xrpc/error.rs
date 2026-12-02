/// Errors returned by the XRPC client.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("XRPC error {status}: {error} — {message}")]
    Xrpc {
        status: u16,
        error: String,
        message: String,
    },
    #[error("rate limited, retry after {retry_after:?}")]
    RateLimited {
        retry_after: Option<std::time::Duration>,
    },
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("response too large: {size} bytes exceeds limit {limit}")]
    ResponseTooLarge { size: u64, limit: u64 },
}

impl Error {
    /// Whether this error is a 429 Too Many Requests response.
    pub fn is_rate_limited(&self) -> bool {
        matches!(
            self,
            Error::RateLimited { .. } | Error::Xrpc { status: 429, .. }
        )
    }

    /// Whether this error represents a transient failure that may succeed on
    /// retry (429, 500, 502, 503, 504, or network-level transport errors).
    pub fn is_transient(&self) -> bool {
        match self {
            Error::RateLimited { .. } => true,
            Error::Xrpc { status, .. } => matches!(status, 429 | 500 | 502 | 503 | 504),
            Error::Network(e) => {
                // Network errors (timeouts, connection resets/refused, mid-stream
                // body errors) are transient; URL/builder errors are not.
                #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
                if e.is_connect() {
                    return true;
                }
                e.is_timeout() || e.is_body() || e.is_request()
            }
            Error::Json(_) | Error::ResponseTooLarge { .. } => false,
        }
    }

    /// Extract the server-directed wait duration from a rate-limit error, if any.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            Error::RateLimited { retry_after } => *retry_after,
            _ => None,
        }
    }
}

/// Report whether `err` represents a transient failure that may succeed on retry.
pub fn is_transient(err: &Error) -> bool {
    err.is_transient()
}

/// Report whether `err` is a 429 Too Many Requests rate-limit error.
pub fn is_rate_limited(err: &Error) -> bool {
    err.is_rate_limited()
}

/// Extract the server-directed retry delay from a rate-limit error, if present.
pub fn retry_after(err: &Error) -> Option<std::time::Duration> {
    err.retry_after()
}

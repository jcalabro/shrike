use std::sync::Arc;

use bytes::Bytes;
use serde::{Serialize, de::DeserializeOwned};

use crate::crypto::P256SigningKey;
use crate::oauth::OAuthError;
use crate::oauth::dpop::{self, NonceStore};
use crate::oauth::session::Session;
use crate::oauth::token::TokenSet;

/// Raw HTTP response returned by [`AuthenticatedClient::query_raw`] and
/// [`AuthenticatedClient::procedure_raw`].
#[derive(Debug, Clone)]
pub struct RawResponse {
    pub body: Vec<u8>,
    pub headers: reqwest::header::HeaderMap,
    pub content_type: Option<String>,
}

/// HTTP client with DPoP authentication for AT Protocol XRPC calls.
///
/// Adds `Authorization: DPoP {access_token}` and `DPoP: {proof}` headers
/// to every request. Handles `use_dpop_nonce` retry automatically.
pub struct AuthenticatedClient {
    http: reqwest::Client,
    host: String,
    dpop_key: P256SigningKey,
    token_set: tokio::sync::RwLock<TokenSet>,
    nonces: Arc<NonceStore>,
}

impl AuthenticatedClient {
    /// Create from a session. The `host` is the PDS URL (audience).
    pub fn from_session(session: &Session, nonces: Arc<NonceStore>) -> Result<Self, OAuthError> {
        let dpop_key = session.dpop_key()?;
        let host = session.token_set.aud.clone();
        Ok(Self {
            http: reqwest::Client::new(),
            host,
            dpop_key,
            token_set: tokio::sync::RwLock::new(session.token_set.clone()),
            nonces,
        })
    }

    /// Returns the host (PDS URL / audience) this client targets.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Execute an XRPC query (GET) with DPoP authentication.
    pub async fn query<P: Serialize, O: DeserializeOwned>(
        &self,
        nsid: &str,
        params: &P,
    ) -> Result<O, OAuthError> {
        let url = format!("{}/xrpc/{}", self.host, nsid);

        // Hold the read lock only long enough to clone the access token.
        let access_token = {
            let token_set = self.token_set.read().await;
            token_set.access_token.clone()
        };

        // Create DPoP proof with ath (access token hash)
        let nonce = self.nonces.get(&NonceStore::origin_from_url(&url)?);
        let proof = dpop::create_dpop_proof(
            &self.dpop_key,
            "GET",
            &url,
            nonce.as_deref(),
            Some(&access_token),
        )?;

        let rb = self
            .http
            .get(&url)
            .query(&crate::outbound::query_pairs(params)?)
            .header("Authorization", format!("DPoP {access_token}"))
            .header("DPoP", &proof);
        let resp = crate::outbound::apply_user_agent(rb).send().await?;

        // Update nonce from response
        self.update_nonce_from_response(&url, &resp)?;

        // Handle DPoP nonce retry
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED
            && resp
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.contains("use_dpop_nonce"))
        {
            return self.query_retry(nsid, params, &url, &access_token).await;
        }

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(OAuthError::Http(format!(
                "XRPC {nsid} returned {status}: {body}"
            )));
        }

        resp.json::<O>()
            .await
            .map_err(|e| OAuthError::Json(e.to_string()))
    }

    /// Retry a query after receiving a `use_dpop_nonce` response.
    async fn query_retry<P: Serialize, O: DeserializeOwned>(
        &self,
        nsid: &str,
        params: &P,
        url: &str,
        access_token: &str,
    ) -> Result<O, OAuthError> {
        let nonce = self.nonces.get(&NonceStore::origin_from_url(url)?);
        let proof = dpop::create_dpop_proof(
            &self.dpop_key,
            "GET",
            url,
            nonce.as_deref(),
            Some(access_token),
        )?;

        let rb = self
            .http
            .get(url)
            .query(&crate::outbound::query_pairs(params)?)
            .header("Authorization", format!("DPoP {access_token}"))
            .header("DPoP", &proof);
        let resp = crate::outbound::apply_user_agent(rb).send().await?;

        // Update nonce from retry response
        self.update_nonce_from_response(url, &resp)?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(OAuthError::Http(format!(
                "XRPC {nsid} returned {status}: {body}"
            )));
        }

        resp.json::<O>()
            .await
            .map_err(|e| OAuthError::Json(e.to_string()))
    }

    /// Execute an XRPC procedure (POST with JSON body) with DPoP authentication.
    pub async fn procedure<I: Serialize, O: DeserializeOwned>(
        &self,
        nsid: &str,
        input: &I,
    ) -> Result<O, OAuthError> {
        let url = format!("{}/xrpc/{}", self.host, nsid);

        // Hold the read lock only long enough to clone the access token.
        let access_token = {
            let token_set = self.token_set.read().await;
            token_set.access_token.clone()
        };

        // Create DPoP proof with ath (access token hash)
        let nonce = self.nonces.get(&NonceStore::origin_from_url(&url)?);
        let proof = dpop::create_dpop_proof(
            &self.dpop_key,
            "POST",
            &url,
            nonce.as_deref(),
            Some(&access_token),
        )?;

        let rb = self
            .http
            .post(&url)
            .json(input)
            .header("Authorization", format!("DPoP {access_token}"))
            .header("DPoP", &proof);
        let resp = crate::outbound::apply_user_agent(rb).send().await?;

        // Update nonce from response
        self.update_nonce_from_response(&url, &resp)?;

        // Handle DPoP nonce retry
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED
            && resp
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.contains("use_dpop_nonce"))
        {
            return self.procedure_retry(nsid, input, &url, &access_token).await;
        }

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(OAuthError::Http(format!(
                "XRPC {nsid} returned {status}: {body}"
            )));
        }

        resp.json::<O>()
            .await
            .map_err(|e| OAuthError::Json(e.to_string()))
    }

    /// Retry a procedure after receiving a `use_dpop_nonce` response.
    async fn procedure_retry<I: Serialize, O: DeserializeOwned>(
        &self,
        nsid: &str,
        input: &I,
        url: &str,
        access_token: &str,
    ) -> Result<O, OAuthError> {
        let nonce = self.nonces.get(&NonceStore::origin_from_url(url)?);
        let proof = dpop::create_dpop_proof(
            &self.dpop_key,
            "POST",
            url,
            nonce.as_deref(),
            Some(access_token),
        )?;

        let rb = self
            .http
            .post(url)
            .json(input)
            .header("Authorization", format!("DPoP {access_token}"))
            .header("DPoP", &proof);
        let resp = crate::outbound::apply_user_agent(rb).send().await?;

        // Update nonce from retry response
        self.update_nonce_from_response(url, &resp)?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(OAuthError::Http(format!(
                "XRPC {nsid} returned {status}: {body}"
            )));
        }

        resp.json::<O>()
            .await
            .map_err(|e| OAuthError::Json(e.to_string()))
    }

    /// Execute an XRPC query (GET) with DPoP authentication and return the raw
    /// response bytes (bounded to `max_bytes`) and headers.
    pub async fn query_raw<P: Serialize>(
        &self,
        nsid: &str,
        params: &P,
        max_bytes: usize,
    ) -> Result<RawResponse, OAuthError> {
        let url = format!("{}/xrpc/{}", self.host, nsid);
        let pairs = crate::outbound::query_pairs(params)?;
        let access_token = {
            let token_set = self.token_set.read().await;
            token_set.access_token.clone()
        };

        for attempt in 0..2 {
            let nonce = self.nonces.get(&NonceStore::origin_from_url(&url)?);
            let proof = dpop::create_dpop_proof(
                &self.dpop_key,
                "GET",
                &url,
                nonce.as_deref(),
                Some(&access_token),
            )?;
            let rb = self
                .http
                .get(&url)
                .query(&pairs)
                .header("Authorization", format!("DPoP {access_token}"))
                .header("DPoP", &proof);
            let resp = crate::outbound::apply_user_agent(rb).send().await?;
            self.update_nonce_from_response(&url, &resp)?;

            if attempt == 0 && is_dpop_nonce_challenge(&resp) {
                continue;
            }
            return read_raw_response(nsid, resp, max_bytes).await;
        }

        Err(OAuthError::Http(format!(
            "XRPC {nsid} failed after DPoP nonce retry"
        )))
    }

    /// Execute an XRPC procedure (POST with raw bytes body) with DPoP
    /// authentication, optional query parameters, and bounded response reading.
    ///
    /// Takes `Bytes` so the request body can be cheaply retried on a
    /// `use_dpop_nonce` 401 challenge.
    pub async fn procedure_raw<P: Serialize>(
        &self,
        nsid: &str,
        params: Option<&P>,
        content_type: &str,
        body: Bytes,
        max_bytes: usize,
    ) -> Result<RawResponse, OAuthError> {
        let url = format!("{}/xrpc/{}", self.host, nsid);
        let pairs = match params {
            Some(p) => Some(crate::outbound::query_pairs(p)?),
            None => None,
        };
        let access_token = {
            let token_set = self.token_set.read().await;
            token_set.access_token.clone()
        };

        for attempt in 0..2 {
            let nonce = self.nonces.get(&NonceStore::origin_from_url(&url)?);
            let proof = dpop::create_dpop_proof(
                &self.dpop_key,
                "POST",
                &url,
                nonce.as_deref(),
                Some(&access_token),
            )?;
            let mut rb = self
                .http
                .post(&url)
                .header("Content-Type", content_type)
                .header("Authorization", format!("DPoP {access_token}"))
                .header("DPoP", &proof)
                .body(body.clone());
            if let Some(ref q) = pairs {
                rb = rb.query(q);
            }
            let resp = crate::outbound::apply_user_agent(rb).send().await?;
            self.update_nonce_from_response(&url, &resp)?;

            if attempt == 0 && is_dpop_nonce_challenge(&resp) {
                continue;
            }
            return read_raw_response(nsid, resp, max_bytes).await;
        }

        Err(OAuthError::Http(format!(
            "XRPC {nsid} failed after DPoP nonce retry"
        )))
    }

    /// Extract and store a `DPoP-Nonce` header from a response.
    fn update_nonce_from_response(
        &self,
        url: &str,
        resp: &reqwest::Response,
    ) -> Result<(), OAuthError> {
        if let Some(new_nonce) = resp.headers().get("dpop-nonce")
            && let Ok(nonce_str) = new_nonce.to_str()
        {
            let origin = NonceStore::origin_from_url(url)?;
            self.nonces.set(&origin, nonce_str.to_owned());
        }
        Ok(())
    }
}

fn is_dpop_nonce_challenge(resp: &reqwest::Response) -> bool {
    resp.status() == reqwest::StatusCode::UNAUTHORIZED
        && resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("use_dpop_nonce"))
}

async fn read_raw_response(
    nsid: &str,
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<RawResponse, OAuthError> {
    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let body = crate::outbound::read_capped(resp, 64 * 1024)
            .await
            .ok()
            .flatten()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        return Err(OAuthError::Http(format!(
            "XRPC {nsid} returned {status}: {body}"
        )));
    }
    let headers = resp.headers().clone();
    let content_type = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = crate::outbound::read_capped(resp, max_bytes)
        .await?
        .ok_or_else(|| {
            OAuthError::Http(format!(
                "XRPC {nsid} response body exceeded {max_bytes} byte limit"
            ))
        })?;
    Ok(RawResponse {
        body,
        headers,
        content_type,
    })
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
    use crate::oauth::pkce::base64url_encode;
    use crate::oauth::token::TokenSet;

    fn make_token_set() -> TokenSet {
        TokenSet {
            issuer: "https://example.com".into(),
            sub: "did:plc:test".into(),
            aud: "https://example.com".into(),
            scope: "atproto".into(),
            access_token: "access".into(),
            token_type: "DPoP".into(),
            expires_at: Some(4_000_000_000),
            refresh_token: Some("refresh".into()),
            token_endpoint: "https://example.com/oauth/token".into(),
            revocation_endpoint: "https://example.com/oauth/revoke".into(),
        }
    }

    fn make_session() -> Session {
        let key = crate::crypto::P256SigningKey::generate();
        Session {
            dpop_key_bytes: base64url_encode(&key.to_bytes()),
            token_set: make_token_set(),
        }
    }

    #[test]
    fn authenticated_client_from_session() {
        let session = make_session();
        let nonces = Arc::new(NonceStore::new());
        let client = AuthenticatedClient::from_session(&session, nonces);
        assert!(client.is_ok());
        let client = client.unwrap();
        assert_eq!(client.host(), "https://example.com");
    }

    #[test]
    fn authenticated_client_from_session_preserves_dpop_key() {
        let key = crate::crypto::P256SigningKey::generate();
        let session = Session {
            dpop_key_bytes: base64url_encode(&key.to_bytes()),
            token_set: make_token_set(),
        };
        let nonces = Arc::new(NonceStore::new());
        let client = AuthenticatedClient::from_session(&session, nonces).unwrap();
        assert_eq!(client.dpop_key.to_bytes(), key.to_bytes());
    }

    #[test]
    fn authenticated_client_invalid_key_fails() {
        let session = Session {
            dpop_key_bytes: base64url_encode(&[0u8; 16]), // wrong length
            token_set: make_token_set(),
        };
        let nonces = Arc::new(NonceStore::new());
        let result = AuthenticatedClient::from_session(&session, nonces);
        assert!(result.is_err());
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    #[tokio::test]
    async fn query_raw_and_procedure_raw_nonce_retry_and_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. procedure_raw retries with full body on 401 use_dpop_nonce.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Request 1: challenge with use_dpop_nonce
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s1.read(&mut buf).await.unwrap();
            let req1 = String::from_utf8_lossy(&buf[..n]);
            assert!(req1.contains("POST /xrpc/com.example.upload"));
            let resp1 = "HTTP/1.1 401 Unauthorized\r\n\
                         WWW-Authenticate: DPoP error=\"use_dpop_nonce\"\r\n\
                         DPoP-Nonce: nonce-42\r\n\
                         Content-Length: 0\r\n\
                         Connection: close\r\n\r\n";
            s1.write_all(resp1.as_bytes()).await.unwrap();
            drop(s1);

            // Request 2: retried with body intact
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut buf2 = vec![0u8; 4096];
            let n2 = s2.read(&mut buf2).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf2[..n2]);
            assert!(req2.contains("hello-star-bytes"));
            let resp2 = "HTTP/1.1 200 OK\r\n\
                         Content-Type: application/octet-stream\r\n\
                         Content-Length: 2\r\n\
                         Connection: close\r\n\r\nok";
            s2.write_all(resp2.as_bytes()).await.unwrap();
        });

        let mut session = make_session();
        session.token_set.aud = format!("http://{addr}");
        let nonces = Arc::new(NonceStore::new());
        let client = AuthenticatedClient::from_session(&session, nonces.clone()).unwrap();

        let res = client
            .procedure_raw::<()>(
                "com.example.upload",
                None,
                "application/octet-stream",
                Bytes::from_static(b"hello-star-bytes"),
                1024,
            )
            .await
            .unwrap();
        assert_eq!(res.body, b"ok");
        assert_eq!(
            res.content_type.as_deref(),
            Some("application/octet-stream")
        );
        server.await.unwrap();

        // 2. query_raw enforces max_bytes cap on response body.
        let oversized_url =
            crate::outbound::test_server::serve(crate::outbound::test_server::Body::Chunked {
                len: 4096,
            })
            .await;
        let host = oversized_url.trim_end_matches('/');
        let mut session2 = make_session();
        session2.token_set.aud = host.to_string();
        let client2 = AuthenticatedClient::from_session(&session2, nonces.clone()).unwrap();
        let err = client2
            .query_raw::<()>("com.example.big", &(), 128)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("exceeded 128 byte limit"));

        // 3. query_raw turns non-2xx into OAuthError::Http.
        let err_url = crate::outbound::test_server::serve_status(
            404,
            crate::outbound::test_server::Body::Length {
                declared: 5,
                len: 5,
            },
        )
        .await;
        let mut session3 = make_session();
        session3.token_set.aud = err_url.trim_end_matches('/').to_string();
        let client3 = AuthenticatedClient::from_session(&session3, nonces).unwrap();
        let err = client3
            .query_raw::<()>("com.example.missing", &(), 1024)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("returned 404"));
    }
}

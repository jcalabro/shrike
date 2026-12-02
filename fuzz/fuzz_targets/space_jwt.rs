#![no_main]
use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use shrike::Did;
use shrike::identity::{Identity, IdentityError, IdentityResolver};
use shrike::space::{verify_delegation_token, verify_space_credential};

struct NoopResolver;

#[async_trait::async_trait]
impl IdentityResolver for NoopResolver {
    async fn lookup_did_doc(&self, did: &Did) -> Result<Arc<Identity>, IdentityError> {
        Err(IdentityError::NotFound(did.to_string()))
    }
    async fn purge(&self, _did: &Did) {}
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("tokio current_thread runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let resolver = NoopResolver;
        runtime().block_on(async {
            let _ = verify_delegation_token(s, "did:plc:host#atproto_pds", None, &resolver, None)
                .await;
            let _ = verify_space_credential(s, None, &resolver).await;
        });
    }
});

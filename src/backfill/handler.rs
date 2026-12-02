//! Repo handler trait invoked for each downloaded repository.

use std::future::Future;

use async_trait::async_trait;

use crate::backfill::store::BoxError;
use crate::repo::{Commit, Repo};
use crate::syntax::Did;

/// Receives each fully-downloaded repository.
///
/// Implementations must be safe for concurrent use (`Send + Sync`): the engine
/// calls [`handle_repo`](Self::handle_repo) from its worker pool.
///
/// By the time `handle_repo` fires, the engine has already:
/// - downloaded the full CAR stream from the DID's PDS
/// - parsed it via [`Repo::load_car`], verifying every block CID and complete
///   MST/record reachability
/// - checked that the CAR commit's DID matches the requested DID
/// - if [`Options::verify_commits`](super::Options::verify_commits) was set,
///   verified the commit signature against [`Options::directory`](super::Options::directory)
///
/// An `Ok(())` return advances the DID to [`State::Complete`](super::State::Complete)
/// via [`Store::on_complete`](super::Store::on_complete). An `Err` feeds the
/// engine's retry/backoff path; if retries are exhausted the DID transitions to
/// [`State::Failed`](super::State::Failed) via [`Store::on_fail`](super::Store::on_fail).
#[async_trait]
pub trait Handler: Send + Sync {
    async fn handle_repo(&self, did: &Did, repo: &Repo, commit: &Commit) -> Result<(), BoxError>;
}

/// Adapter allowing an async closure or function to be used as a [`Handler`].
pub struct HandlerFn<F>(pub F);

#[async_trait]
impl<F, Fut> Handler for HandlerFn<F>
where
    F: Fn(Did, Repo, Commit) -> Fut + Send + Sync,
    Fut: Future<Output = Result<(), BoxError>> + Send,
{
    async fn handle_repo(&self, did: &Did, repo: &Repo, commit: &Commit) -> Result<(), BoxError> {
        // HandlerFn takes owned values for ergonomic closures; clone the small
        // metadata and re-open a lightweight view when needed. For zero-copy
        // handling, implement `Handler` directly.
        let car = repo.export_car().map_err(|e| Box::new(e) as BoxError)?;
        let owned_repo = Repo::load_car(&car).map_err(|e| Box::new(e) as BoxError)?;
        (self.0)(did.clone(), owned_repo, commit.clone()).await
    }
}

use std::sync::Arc;

use futures_util::{stream, Stream, StreamExt};

use crate::{
    check::{CheckOptions, CheckResult},
    dial::DialOptions,
    error::{Error, Result},
    route::SharedRoute,
    spec::Spec,
};

/// An individual check result and its failure, if any.
#[derive(Clone, Debug)]
pub struct CheckOutcome {
    pub result: CheckResult,
    pub error: Option<Error>,
}

/// Target checks, connection setup and the worker limit for batches.
#[derive(Clone, Debug, Default)]
pub struct BatchOptions {
    pub check: CheckOptions,
    pub dial: DialOptions,
    /// Parallel checks; 0 uses 16.
    pub concurrency: usize,
}

/// Checks proxies with bounded parallelism and preserves input order. Every
/// check shares one route, so a proxy host is resolved once per batch. An
/// invalid route configuration (`opts.dial`) fails the whole call up front;
/// a failed item has its own `error`. Dropping the future cancels the rest.
pub async fn check_all(specs: &[Spec], opts: BatchOptions) -> Result<Vec<CheckOutcome>> {
    let n = concurrency(&opts);
    let route = shared_route(&opts)?;
    let check = Arc::new(opts.check);
    Ok(stream::iter(specs.iter().cloned().map(|spec| check_one(spec, route.clone(), check.clone())))
        .buffered(n)
        .collect()
        .await)
}

/// Like [`check_all`], but yields `(index, outcome)` as each check finishes,
/// for progress reporting. Stop consuming to cancel the rest.
pub fn check_stream(specs: Vec<Spec>, opts: BatchOptions) -> Result<impl Stream<Item = (usize, CheckOutcome)>> {
    let n = concurrency(&opts);
    let route = shared_route(&opts)?;
    let check = Arc::new(opts.check);
    Ok(stream::iter(specs.into_iter().enumerate().map(move |(i, spec)| {
        let (route, check) = (route.clone(), check.clone());
        async move { (i, check_one(spec, route, check).await) }
    }))
    .buffer_unordered(n))
}

/// One route for the whole batch: each proxy host is resolved once and a
/// broken route configuration fails here instead of once per item.
fn shared_route(opts: &BatchOptions) -> Result<Arc<SharedRoute>> {
    let route = SharedRoute::new(opts.dial.clone());
    route.get()?;
    Ok(Arc::new(route))
}

fn concurrency(opts: &BatchOptions) -> usize {
    if opts.concurrency == 0 {
        16
    } else {
        opts.concurrency
    }
}

async fn check_one(spec: Spec, route: Arc<SharedRoute>, check: Arc<CheckOptions>) -> CheckOutcome {
    match route.dialer(spec.clone()) {
        Ok(dialer) => {
            let (result, outcome) = dialer.check_full(&check).await;
            CheckOutcome { result, error: outcome.err() }
        }
        Err(e) => CheckOutcome { result: CheckResult::empty(spec), error: Some(e) },
    }
}

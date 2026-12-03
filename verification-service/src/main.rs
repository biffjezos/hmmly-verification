// ============================================================
// bOOmbOOm.NOW! — verification-service (Rust)
// Live human check before registration. Footage is processed in memory only and never stored: sealed frames come
// in, are opened with a one-attempt ephemeral key, checked, and wiped. See docs/verification-service.md.
// ============================================================
#![forbid(unsafe_code)]

mod attest;
mod channel;
mod detect;
mod http;
mod mode;
mod session;
mod store;

use std::{env, sync::Arc};

use bbn_auth::{CalleeContext, Role};
use tokio::sync::Semaphore;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let die = |what: &str, e: String| -> ! {
        eprintln!("FATAL: {what}: {e}");
        std::process::exit(1)
    };

    let port: u16 = env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8080);
    let auth = CalleeContext::configure(Role::VERIFICATION).unwrap_or_else(|e| die("keys", e));
    let detector = detect::Detector::load().unwrap_or_else(|e| die("pose models", e));
    let mode = mode::Mode::from_env().unwrap_or_else(|e| die("mode", e));
    let attester = attest::from_env().unwrap_or_else(|e| die("attestation", e));
    // The sealed headshots live in their OWN database: another variable and name than the account data.
    let uri = env::var("VERIFICATION_MONGO_URI").unwrap_or_else(|_| die("store", "VERIFICATION_MONGO_URI is not set".into()));
    let db_name = env::var("VERIFICATION_DB_NAME").unwrap_or_else(|_| "verification".into());
    let store = store::Store::mongo(&uri, &db_name).await.unwrap_or_else(|e| die("store", e));

    let state = http::AppState {
        auth,
        core: Arc::new(http::Core {
            sessions: session::Sessions::default(),
            store,
            mode,
            pose: Arc::new(detector),
            attester: Arc::from(attester),
            busy: Arc::new(Semaphore::new(http::MAX_PARALLEL_CHECKS)),
        }),
    };

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.unwrap_or_else(|e| die("bind", e.to_string()));
    println!("[verification] Running on :{port}");
    axum::serve(listener, http::router(state)).await.unwrap_or_else(|e| die("serve", e.to_string()));
}

mod apple;
mod store;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use apple::Apple;
use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    sync::{Arc, Mutex},
    time::Duration,
};
use store::Store;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use url::Url;

struct Login {
    state: String,
    challenge: String,
    nonce: String,
    browser: String,
}
struct Grant {
    profile: Profile,
    challenge: String,
}
#[derive(Serialize)]
struct Profile {
    sub: String,
    email: String,
    email_verified: bool,
}

struct App {
    apple: Apple,
    redirect: Url,
    client_id: String,
    secret_hash: [u8; 32],
    pending: Mutex<Store<Login>>,
    codes: Mutex<Store<Grant>>,
    tokens: Mutex<Store<Profile>>,
    exchanges: Semaphore,
}

impl App {
    fn new(apple: Apple, redirect: Url, client_id: String, secret: &str) -> Self {
        Self {
            apple,
            redirect,
            client_id,
            secret_hash: Sha256::digest(secret.as_bytes()).into(),
            pending: Mutex::new(Store::new(300)),
            codes: Mutex::new(Store::new(60)),
            tokens: Mutex::new(Store::new(60)),
            exchanges: Semaphore::new(16),
        }
    }
}

fn random() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}
fn challenge(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

fn router(app: App) -> Router {
    Router::new()
        .route("/health", get(|| async { StatusCode::NO_CONTENT }))
        .route("/authorize", get(authorize))
        .route("/callback", post(callback))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn(headers))
        .with_state(Arc::new(app))
}

async fn headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        ("pragma", "no-cache"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ] {
        res.headers_mut().insert(name, value.parse().unwrap());
    }
    res
}

#[derive(Deserialize)]
struct Authorization {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    scope: String,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
}

type HttpResult = Result<Response, StatusCode>;
const INVALID: StatusCode = StatusCode::BAD_REQUEST;
const BUSY: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

async fn authorize(State(app): State<Arc<App>>, Query(q): Query<Authorization>) -> HttpResult {
    if q.client_id != app.client_id
        || q.redirect_uri != app.redirect.as_str()
        || q.response_type != "code"
        || q.scope != "email"
        || q.state.is_empty()
        || q.state.len() > 512
        || q.code_challenge_method != "S256"
        || URL_SAFE_NO_PAD
            .decode(&q.code_challenge)
            .map_or(true, |bytes| bytes.len() != 32)
    {
        return Err(INVALID);
    }
    let nonce = random();
    let browser = random();
    let key = app
        .pending
        .lock()
        .unwrap()
        .insert(Login {
            state: q.state,
            challenge: q.code_challenge,
            nonce: nonce.clone(),
            browser: browser.clone(),
        })
        .ok_or(BUSY)?;
    let url = app.apple.authorize(&key, &nonce);
    let mut res = Redirect::to(url.as_str()).into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, cookie(&key, &browser, 300));
    Ok(res)
}

// Apple's cross-site POST needs SameSite=None. Each tab has its own binding.
fn cookie(key: &str, value: &str, ttl: u32) -> header::HeaderValue {
    format!("__Host-apple-{key}={value}; Path=/; Max-Age={ttl}; Secure; HttpOnly; SameSite=None")
        .parse()
        .unwrap()
}

#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(form): Form<Callback>,
) -> HttpResult {
    let _permit = app.exchanges.try_acquire().map_err(|_| BUSY)?;
    let cookie_name = format!("__Host-apple-{}", form.state);
    let browser = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .find(|(name, _)| *name == cookie_name)
        .map(|(_, v)| v)
        .ok_or(INVALID)?;
    let login = app
        .pending
        .lock()
        .unwrap()
        .take_if(&form.state, |l| {
            bool::from(l.browser.as_bytes().ct_eq(browser.as_bytes()))
        })
        .ok_or(INVALID)?;
    let mut redirect = app.redirect.clone();
    redirect
        .query_pairs_mut()
        .append_pair("state", &login.state);
    let code = match (form.code, form.error) {
        (Some(code), None) if !code.is_empty() => Some(code),
        (None, Some(_)) => None,
        _ => return Err(INVALID),
    };
    let result = match code {
        None => Err(("access_denied", "Apple sign-in was cancelled.")),
        Some(code) => match tokio::time::timeout(
            Duration::from_secs(12),
            app.apple.exchange(&code, &login.nonce),
        )
        .await
        {
            Ok(Ok(profile)) => app
                .codes
                .lock()
                .unwrap()
                .insert(Grant {
                    profile,
                    challenge: login.challenge,
                })
                .ok_or(("temporarily_unavailable", "Please retry sign-in.")),
            Ok(Err(_)) => Err(("server_error", "Unable to verify Apple sign-in.")),
            Err(_) => Err(("temporarily_unavailable", "Apple sign-in timed out.")),
        },
    };
    // Rauthy displays both fields. Never relay provider bodies or credentials.
    match result {
        Ok(key) => {
            redirect.query_pairs_mut().append_pair("code", &key);
        }
        Err((error, message)) => {
            redirect
                .query_pairs_mut()
                .append_pair("error", error)
                .append_pair("error_description", message);
        }
    }
    let mut res = Redirect::to(redirect.as_str()).into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, cookie(&form.state, "", 0));
    Ok(res)
}

#[derive(Deserialize)]
struct Exchange {
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    grant_type: String,
    code: String,
    code_verifier: String,
}

async fn token(State(app): State<Arc<App>>, Form(f): Form<Exchange>) -> HttpResult {
    let digest: [u8; 32] = Sha256::digest(f.client_secret.as_bytes()).into();
    let fail = |error: &str| (INVALID, Json(serde_json::json!({"error":error}))).into_response();
    if !bool::from(digest.ct_eq(&app.secret_hash)) || f.client_id != app.client_id {
        return Ok(fail("invalid_client"));
    }
    if f.grant_type != "authorization_code" {
        return Ok(fail("unsupported_grant_type"));
    }
    if f.redirect_uri != app.redirect.as_str()
        || !(43..=128).contains(&f.code_verifier.len())
        || !f
            .code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    {
        return Ok(fail("invalid_grant"));
    }
    let proof = challenge(&f.code_verifier);
    let Some(grant) = app.codes.lock().unwrap().take_if(&f.code, |g| {
        bool::from(g.challenge.as_bytes().ct_eq(proof.as_bytes()))
    }) else {
        return Ok(fail("invalid_grant"));
    };
    let access = app
        .tokens
        .lock()
        .unwrap()
        .insert(grant.profile)
        .ok_or(BUSY)?;
    Ok(Json(serde_json::json!({"access_token":access,"token_type":"Bearer","expires_in":60,"scope":"email"})).into_response())
}

async fn userinfo(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let key = headers
        .get(header::AUTHORIZATION)
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match key.and_then(|k| app.tokens.lock().unwrap().take_if(k, |_| true)) {
        Some(profile) => Json(profile).into_response(),
        None => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response(),
    }
}

fn setting(name: &str) -> Result<String> {
    let value = env::var(name).with_context(|| format!("set {name}"))?;
    ensure!(
        !value.trim().is_empty() && value.trim() == value,
        "invalid {name}"
    );
    Ok(value)
}

fn endpoint(value: &str) -> Result<Url> {
    let url = Url::parse(value)?;
    ensure!(
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.as_str() == value,
        "expected a canonical HTTPS endpoint"
    );
    Ok(url)
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(8))
        .build()?)
}

fn config() -> Result<App> {
    let callback = endpoint(&setting("APPLE_CALLBACK_URL")?)?;
    ensure!(
        callback.path() == "/callback",
        "APPLE_CALLBACK_URL must end in /callback"
    );
    let apple = Apple {
        service: setting("APPLE_SERVICE_ID")?,
        team: setting("APPLE_TEAM_ID")?,
        kid: setting("APPLE_KEY_ID")?,
        key: jsonwebtoken::EncodingKey::from_ec_pem(&fs::read(setting("APPLE_KEY_FILE")?)?)?,
        callback: callback.to_string(),
        http: http_client()?,
        keys: Default::default(),
        #[cfg(test)]
        mock_origin: String::new(),
    };
    apple.client_jwt().context("cannot sign with Apple key")?;
    let secret = fs::read_to_string(setting("CLIENT_SECRET_FILE")?)?;
    let secret = secret.trim_end();
    ensure!(
        (32..=256).contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_graphic()),
        "invalid client secret"
    );
    Ok(App::new(
        apple,
        endpoint(&setting("RAUTHY_REDIRECT_URI")?)?,
        setting("CLIENT_ID")?,
        secret,
    ))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let app = config()?;
    let address = env::var("LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(address).await?;
    eprintln!("Apple OAuth Bridge listening on {}", listener.local_addr()?);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, router(app))
        .with_graceful_shutdown(async move {
            tokio::select! {_=term.recv()=>(),_=tokio::signal::ctrl_c()=>()}
        })
        .await?;
    Ok(())
}

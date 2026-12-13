use super::*;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
use rand_core::OsRng;
use reqwest::{Client, Response as Reply};
use rsa::{RsaPrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

const APPLE: &str = "https://appleid.apple.com";
const CLIENT: &str = "test-bridge";
const CALLBACK: &str = "https://bridge.example.org/callback";
const REDIRECT: &str = "https://login.example.org/auth/v1/providers/callback";
const SERVICE: &str = "org.example.test";
type Pairs = HashMap<String, String>;

async fn listen(addr: &str, router: Router) -> String {
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

// No upstream override exists in the release binary. All keys are ephemeral.
async fn fixture(redirect: &str, secret: &str) -> App {
    static RSA: OnceLock<RsaPrivateKey> = OnceLock::new();
    let rsa = RSA.get_or_init(|| RsaPrivateKey::new(&mut OsRng, 2048).unwrap());
    let signing =
        EncodingKey::from_rsa_pem(rsa.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes()).unwrap();
    let keys = json!({"keys":[{"kid":"test","alg":"RS256","kty":"RSA","use":"sig",
        "n":URL_SAFE_NO_PAD.encode(rsa.n().to_bytes_be()),"e":URL_SAFE_NO_PAD.encode(rsa.e().to_bytes_be())}]});
    let ec = p256::SecretKey::random(&mut OsRng);
    let verifying = DecodingKey::from_ec_pem(
        ec.public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let mock=Router::new().route("/auth/keys",get(move ||async move {Json(keys)}))
        .route("/auth/token",post(move |Form(f):Form<Pairs>|async move {
            assert_eq!(f["redirect_uri"],CALLBACK);
            assert_eq!(f["client_id"],SERVICE);
            assert_eq!(f["grant_type"],"authorization_code");
            let mut validation=Validation::new(Algorithm::ES256);
            validation.set_issuer(&["TEAM"]);
            validation.set_audience(&[APPLE]);
            let jwt=decode::<Value>(&f["client_secret"],&verifying,&validation).unwrap();
            assert_eq!(jwt.header.kid.as_deref(),Some("KEY"));
            assert_eq!(jwt.claims["sub"],SERVICE);
            let (mode,nonce)=f["code"].split_once(':').unwrap();
            let now=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let mut claims=json!({"sub":"stable-apple-sub","email":"relay@example.org","email_verified":"true",
                "iss":APPLE,"nonce":nonce,"aud":SERVICE,"iat":now,"exp":now+180});
            let mut header=Header::new(Algorithm::RS256);
            header.kid=Some("test".into());
            match mode {
                "unverified"=>claims["email_verified"]=json!(false),
                "aud"=>claims["aud"]=json!("other"),
                "iss"=>claims["iss"]=json!("https://other.example.org"),
                "nonce"=>claims["nonce"]=json!("other"),
                "expired"=>claims["exp"]=json!(now-60),
                "unknown"=>header.kid=Some("other".into()),
                "no_email"=>claims["email"]=Value::Null,
                "bool"=>claims["email_verified"]=json!(true),
                "ok"|"signature"=>(),
                _=>panic!("unexpected mock mode")
            }
            let mut token=encode(&header,&claims,&signing).unwrap();
            if mode=="signature" {
                let start=token.rfind('.').unwrap()+1;
                let other=if token.as_bytes()[start]==b'a' {"b"} else {"a"};
                token.replace_range(start..start+1,other);
            }
            Json(json!({"id_token":token,"access_token":"never-forward"}))
        }));
    let apple = Apple {
        service: SERVICE.into(),
        team: "TEAM".into(),
        kid: "KEY".into(),
        key: EncodingKey::from_ec_pem(ec.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes()).unwrap(),
        callback: CALLBACK.into(),
        http: http_client().unwrap(),
        keys: Default::default(),
        mock_origin: listen("127.0.0.1:0", mock).await,
    };
    App::new(apple, Url::parse(redirect).unwrap(), CLIENT.into(), secret)
}

fn param(url: &Url, name: &str) -> String {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .unwrap()
        .1
        .into_owned()
}
fn location(res: &Reply) -> Url {
    Url::parse(res.headers()["location"].to_str().unwrap()).unwrap()
}
fn cookies(res: &Reply) -> String {
    res.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap())
        .collect::<Vec<_>>()
        .join("; ")
}

async fn apple_return(http: &Client, authorize: Url, mode: &str) -> Reply {
    let start = http.get(authorize.clone()).send().await.unwrap();
    assert_eq!(start.status(), 303);
    let dest = location(&start);
    assert_eq!(param(&dest, "response_mode"), "form_post");
    assert_eq!(param(&dest, "scope"), "email");
    assert_eq!(param(&dest, "redirect_uri"), CALLBACK);
    assert_ne!(param(&dest, "state"), param(&authorize, "state"));
    let callback = authorize.join("/callback").unwrap();
    let mut data = json!({"state":param(&dest,"state")});
    if mode == "cancel" {
        data["error"] = json!("user_cancelled_authorize");
    } else {
        data["code"] = json!(format!("{mode}:{}", param(&dest, "nonce")));
    }
    let post = || http.post(callback.clone()).form(&data);
    assert_eq!(post().send().await.unwrap().status(), 400);
    let result = post()
        .header("cookie", cookies(&start))
        .send()
        .await
        .unwrap();
    assert_eq!(
        post()
            .header("cookie", cookies(&start))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    result
}

#[tokio::test]
async fn rejects_invalid_apple_identity() {
    let app = fixture(REDIRECT, "unused").await;
    for mode in [
        "unverified",
        "aud",
        "iss",
        "nonce",
        "expired",
        "unknown",
        "no_email",
        "signature",
    ] {
        assert!(
            app.apple
                .exchange(&format!("{mode}:xyz"), "xyz")
                .await
                .is_err(),
            "{mode}"
        );
    }
    assert!(app.apple.exchange("bool:xyz", "xyz").await.is_ok());
}

#[tokio::test]
async fn oauth_roundtrip() {
    let http = http_client().unwrap();
    let secret = random();
    let base = listen("127.0.0.1:0", router(fixture(REDIRECT, &secret).await)).await;
    let verifier = random();
    let mut url = Url::parse(&format!("{base}/authorize")).unwrap();
    url.query_pairs_mut().extend_pairs([
        ("client_id", CLIENT),
        ("scope", "email"),
        ("state", "state & +"),
        ("code_challenge", &challenge(&verifier)),
        ("code_challenge_method", "S256"),
        ("response_type", "code"),
        ("redirect_uri", REDIRECT),
    ]);
    for (from, to) in [
        ("login.example", "else.example"),
        ("S256", "plain"),
        (CLIENT, "other"),
    ] {
        assert_eq!(
            http.get(url.as_str().replace(from, to))
                .send()
                .await
                .unwrap()
                .status(),
            400
        );
    }
    let error = location(&apple_return(&http, url.clone(), "cancel").await);
    assert_eq!(param(&error, "error"), "access_denied");
    assert_eq!(param(&error, "state"), "state & +");
    let invalid = apple_return(&http, url.clone(), "signature").await;
    assert_eq!(param(&location(&invalid), "error"), "server_error");
    assert!(!location(&invalid).query_pairs().any(|(k, _)| k == "code"));
    let res = apple_return(&http, url, "ok").await;
    assert_eq!(res.status(), 303);
    assert_eq!(res.headers()["cache-control"], "no-store");
    let back = location(&res);
    assert_eq!(param(&back, "state"), "state & +");
    let exchange = |proof: &str, key: &str| {
        http.post(format!("{base}/token"))
            .form(&json!({
        "client_id":CLIENT,"client_secret":key,"grant_type":"authorization_code",
        "redirect_uri":REDIRECT,"code":param(&back,"code"),"code_verifier":proof}))
            .send()
    };
    assert_eq!(exchange(&random(), &secret).await.unwrap().status(), 400);
    assert_eq!(exchange(&verifier, "wrong").await.unwrap().status(), 400);
    let (a, b) = tokio::join!(exchange(&verifier, &secret), exchange(&verifier, &secret));
    let mut results = [a.unwrap(), b.unwrap()];
    results.sort_by_key(|r| r.status());
    let [success, duplicate] = results;
    assert_eq!(duplicate.status(), 400);
    let token: Value = success.json().await.unwrap();
    assert_ne!(token["access_token"], "never-forward");
    let profile = || {
        http.get(format!("{base}/userinfo"))
            .bearer_auth(token["access_token"].as_str().unwrap())
            .send()
    };
    let user: Value = profile().await.unwrap().json().await.unwrap();
    assert_eq!(
        user,
        json!({"sub":"stable-apple-sub","email":"relay@example.org","email_verified":true})
    );
    assert_eq!(profile().await.unwrap().status(), 401);
}

#[test]
fn only_canonical_https_endpoints() {
    for bad in [
        "http://example.org/cb",
        "https://u@example.org/cb",
        "https://example.org/cb#frag",
        "https://example.org/cb?q=x",
    ] {
        assert!(endpoint(bad).is_err());
    }
    assert!(endpoint(CALLBACK).is_ok());
}

mod rauthy;

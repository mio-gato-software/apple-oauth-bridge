//! Runs only inside tests/rauthy.sh, on a separate network with synthetic credentials.
use super::*;
use spow::pow::Pow;

const API: &str = "http://rauthy.test:8080/auth/v1";
const BRIDGE: &str = "http://bridge:8181";

async fn check(res: Reply, status: u16) -> Reply {
    if res.status() != status {
        let code = res.status();
        let path = res.url().path().to_owned();
        let message = res.json::<Value>().await.unwrap_or_default();
        panic!(
            "{path} received {code}, expected {status}: {}",
            message["message"]
        );
    }
    res
}

#[tokio::test]
#[ignore = "requires the isolated Docker network and bootstrap in tests/rauthy.sh"]
async fn real_rauthy() {
    let admin = env::var("TEST_API_SECRET").unwrap();
    let client = http_client().unwrap();
    let secret = random();
    let app = fixture(&format!("{API}/providers/callback"), &secret).await;
    listen("0.0.0.0:8181", router(app)).await;
    for _ in 0..100 {
        if client
            .get(format!("{API}/oidc/.well-known/openid-configuration"))
            .send()
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let resp = client
        .post(format!("{API}/providers/create"))
        .header("Authorization", format!("API-Key bridge${admin}"))
        .json(&json!({
            "typ":"custom","name":"Apple Test","enabled":true,"issuer":BRIDGE,
            "authorization_endpoint":format!("{BRIDGE}/authorize"),
            "token_endpoint":format!("{BRIDGE}/token"),
            "userinfo_endpoint":format!("{BRIDGE}/userinfo"),
            "use_pkce":true,"client_secret_basic":false,"client_secret_post":true,
            "auto_onboarding":true,"auto_link":false,"hide_login":true,
            "client_id":CLIENT,"client_secret":secret,"scope":"email"
        }))
        .send()
        .await
        .unwrap();
    let provider: Value = check(resp, 200).await.json().await.unwrap();
    let redirect = "https://app.example.org/callback";
    let res = client
        .post(format!("{API}/clients"))
        .header("Authorization", format!("API-Key bridge${admin}"))
        .json(&json!({"id":"bridge-test","confidential":false,"redirect_uris":[redirect]}))
        .send()
        .await
        .unwrap();
    check(res, 200).await;
    let mut first = None;
    for _ in 0..2 {
        let res = client
            .post(format!("{API}/oidc/session"))
            .send()
            .await
            .unwrap();
        let session = cookies(&res);
        let info: Value = res.json().await.unwrap();
        let csrf = info["csrf_token"].as_str().unwrap();
        let verifier = random();
        let app_verifier = random();

        let mut payload = json!({"client_id":"bridge-test","redirect_uri":redirect,
            "scopes":["openid","email","profile"],"provider_id":provider["id"],"pkce_challenge":challenge(&verifier),
            "code_challenge":challenge(&app_verifier),"code_challenge_method":"S256"});
        let start = loop {
            let pow = client
                .post(format!("{API}/pow"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            payload["pow"] = json!(Pow::work(&pow).unwrap());
            let res = client
                .post(format!("{API}/providers/login"))
                .header("cookie", &session)
                .header("x-csrf-token", csrf)
                .json(&payload)
                .send()
                .await
                .unwrap();
            if res.status() == 400 && payload.get("consent").is_none() {
                let err: Value = res.json().await.unwrap();
                let content: Value = serde_json::from_str(err["message"].as_str().unwrap())
                    .expect("expected a consent challenge");
                let content = &content["content"];
                let accepted: Vec<_> = content["scopes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| &s["name"])
                    .collect();
                payload["consent"] =
                    json!({"content_hash":content["content_hash"],"accepted_scopes":accepted});
                continue;
            }
            break check(res, 202).await;
        };
        let back = location(&apple_return(&client, location(&start), "ok").await);
        let combined = format!("{session}; {}", cookies(&start));
        let xsrf = start.text().await.unwrap();
        let response = client
            .post(format!("{API}/providers/callback"))
            .header("cookie", combined)
            .header("x-csrf-token", csrf)
            .json(
                &json!({"state":param(&back,"state"),"code":param(&back,"code"),
                "xsrf_token":xsrf,"pkce_verifier":verifier}),
            )
            .send()
            .await
            .unwrap();
        let app_url = location(&check(response, 202).await);
        let res = client
            .post(format!("{API}/oidc/token"))
            .form(
                &json!({"client_id":"bridge-test","grant_type":"authorization_code",
            "code":param(&app_url,"code"),"code_verifier":app_verifier,"redirect_uri":redirect}),
            )
            .send()
            .await
            .unwrap();
        let tokens: Value = check(res, 200).await.json().await.unwrap();
        let resp = client
            .get(format!("{API}/oidc/userinfo"))
            .bearer_auth(tokens["access_token"].as_str().unwrap())
            .send()
            .await
            .unwrap();
        let user: Value = check(resp, 200).await.json().await.unwrap();
        assert_eq!(user["email"], "relay@example.org");
        assert!(user["sub"].is_string());
        assert_eq!(*first.get_or_insert(user["sub"].clone()), user["sub"]);
    }
}

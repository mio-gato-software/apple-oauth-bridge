//! The only upstream. No request controls the issuer, token or key endpoints.
use crate::Profile;
use anyhow::{Context, Result, ensure};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
    jwk::JwkSet,
};
use serde::Deserialize;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use url::Url;

const ISSUER: &str = "https://appleid.apple.com";

pub struct Apple {
    pub service: String,
    pub team: String,
    pub kid: String,
    pub key: EncodingKey,
    pub callback: String,
    pub http: reqwest::Client,
    pub keys: Mutex<Option<(Instant, JwkSet)>>,
    #[cfg(test)]
    pub mock_origin: String,
}

#[derive(Deserialize)]
struct Tokens {
    id_token: String,
}

#[derive(Deserialize)]
struct Identity {
    sub: String,
    email: String,
    email_verified: serde_json::Value,
    nonce: String,
    iat: u64,
    aud: String,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

impl Apple {
    fn origin(&self) -> &str {
        #[cfg(test)]
        {
            &self.mock_origin
        }
        #[cfg(not(test))]
        {
            ISSUER
        }
    }

    pub fn authorize(&self, state: &str, nonce: &str) -> Url {
        let mut url =
            Url::parse(&format!("{}/auth/authorize", self.origin())).expect("fixed Apple URL");
        url.query_pairs_mut().extend_pairs([
            ("client_id", self.service.as_str()),
            ("redirect_uri", &self.callback),
            ("response_type", "code"),
            ("scope", "email"),
            ("response_mode", "form_post"),
            ("nonce", nonce),
            ("state", state),
        ]);
        url
    }

    pub fn client_jwt(&self) -> Result<String> {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.clone());
        let issued = now()?;
        let claims = serde_json::json!({"iss":self.team, "sub":self.service,
            "aud":ISSUER, "iat":issued, "exp":issued+300});
        Ok(encode(&header, &claims, &self.key)?)
    }

    async fn signing_key(&self, kid: &str) -> Result<DecodingKey> {
        // Single flight. Recheck early on rotation, with a cooldown for unknown IDs.
        let mut cache = self.keys.lock().await;
        if cache.as_ref().is_none_or(|(at, keys)| {
            at.elapsed().as_secs() >= 3600
                || (keys.find(kid).is_none() && at.elapsed().as_secs() >= 30)
        }) {
            let response = self
                .http
                .get(format!("{}/auth/keys", self.origin()))
                .send()
                .await?;
            *cache = Some((Instant::now(), read_json(response).await?));
        }
        let jwk = cache
            .as_ref()
            .and_then(|(_, set)| set.find(kid))
            .context("unknown key")?;
        Ok(DecodingKey::from_jwk(jwk)?)
    }

    pub async fn exchange(&self, code: &str, nonce: &str) -> Result<Profile> {
        let response = self
            .http
            .post(format!("{}/auth/token", self.origin()))
            .form(&[
                ("client_id", self.service.as_str()),
                ("client_secret", &self.client_jwt()?),
                ("code", code),
                ("grant_type", "authorization_code"),
                ("redirect_uri", &self.callback),
            ])
            .send()
            .await?;
        let token: Tokens = read_json(response).await?;
        let header = decode_header(&token.id_token)?;
        ensure!(header.alg == Algorithm::RS256);
        let key = self
            .signing_key(&header.kid.context("missing kid")?)
            .await?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[&self.service]);
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
        validation.leeway = 5;
        validation.validate_nbf = true;
        let id = decode::<Identity>(&token.id_token, &key, &validation)?.claims;
        ensure!(id.aud == self.service && id.nonce == nonce);
        let clock = now()?;
        ensure!(id.iat <= clock + 30 && clock.saturating_sub(id.iat) <= 360);
        ensure!(!id.sub.is_empty() && id.sub.len() <= 255);
        ensure!(id.email_verified == true || id.email_verified == "true");
        ensure!(
            id.email.contains('@')
                && id.email.len() <= 320
                && !id.email.contains(char::is_whitespace)
        );
        Ok(Profile {
            sub: id.sub,
            email: id.email,
            email_verified: true,
        })
    }
}

async fn read_json<T: serde::de::DeserializeOwned>(mut response: reqwest::Response) -> Result<T> {
    ensure!(response.status().is_success());
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(body.len() + chunk.len() <= 65536);
        body.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&body)?)
}

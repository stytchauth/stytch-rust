use aws_lc_rs::signature::{ParsedPublicKey, ML_DSA_44};
use base64::{engine::general_purpose, Engine as _};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

const LIVE_URL: &str = "https://api.stytch.com/";
const TEST_URL: &str = "https://test.stytch.com/";

#[derive(Clone)]
pub struct Client {
    pub client: reqwest::Client,
    pub base_url: reqwest::Url,
    pub project_id: String,
    jwks_url: String,
    jwks: Arc<Mutex<Option<(Instant, Jwks)>>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url)
            .finish()
    }
}

pub enum Vertical {
    Consumer,
    B2B,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Jwk {
    pub kty: String,
    pub kid: String,
    pub alg: String,
    pub n: String,
    pub e: String,
}

#[derive(Debug, Clone)]
struct Jwks {
    keys: Vec<Jwk>,
    mldsa44_keys: HashMap<String, ParsedPublicKey>,
}

// Keeps only the RSA keys and the ML-DSA-44 keys from a JWKS. Other keys are
// dropped so that one unusable key does not cause the whole JWKS to be rejected.
impl<'de> Deserialize<'de> for Jwks {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawJwks {
            keys: Vec<serde_json::Value>,
        }

        let raw = RawJwks::deserialize(deserializer)?;
        let mut jwks = Jwks {
            keys: Vec::new(),
            mldsa44_keys: HashMap::new(),
        };
        for key in raw.keys {
            match key["kty"].as_str() {
                Some("RSA") => {
                    if let Ok(jwk) = serde_json::from_value(key) {
                        jwks.keys.push(jwk);
                    }
                }
                Some("AKP") => {
                    if let Some((kid, public_key)) = parse_mldsa44_key(&key) {
                        jwks.mldsa44_keys.insert(kid, public_key);
                    }
                }
                _ => {}
            }
        }
        Ok(jwks)
    }
}

fn parse_mldsa44_key(key: &serde_json::Value) -> Option<(String, ParsedPublicKey)> {
    if key["alg"] != "ML-DSA-44" {
        return None;
    }
    let kid = key["kid"].as_str()?;
    let public_key = general_purpose::URL_SAFE_NO_PAD
        .decode(key["pub"].as_str()?)
        .ok()?;
    let public_key = ParsedPublicKey::new(&ML_DSA_44, public_key).ok()?;
    Some((kid.to_string(), public_key))
}

impl Client {
    pub fn new(project_id: &str, secret: &str) -> crate::Result<Self> {
        let base_url = Self::base_url(project_id);
        Client::new_with_base_url(project_id, secret, base_url, Vertical::Consumer)
    }

    pub fn new_b2b(project_id: &str, secret: &str) -> crate::Result<Self> {
        let base_url = Self::base_url(project_id);
        Client::new_with_base_url(project_id, secret, base_url, Vertical::B2B)
    }

    pub fn new_fraud(project_id: &str, secret: &str) -> crate::Result<Self> {
        let base_url = reqwest::Url::parse("https://telemetry.stytch.com")?;
        Client::new_with_base_url(project_id, secret, base_url, Vertical::Consumer)
    }

    pub fn new_with_base_url(
        project_id: &str,
        secret: &str,
        base_url: reqwest::Url,
        vertical: Vertical,
    ) -> crate::Result<Self> {
        let mut headers = http::header::HeaderMap::new();

        let encoded = general_purpose::STANDARD.encode(format!("{}:{}", project_id, secret));
        let basic_auth = format!("Basic {}", encoded).parse::<http::header::HeaderValue>()?;

        headers.insert(http::header::AUTHORIZATION, basic_auth);

        #[allow(unused_mut)]
        let mut client_builder = reqwest::Client::builder()
            .user_agent(concat!("stytch-rust ", env!("CARGO_PKG_VERSION")))
            .default_headers(headers);

        #[cfg(feature = "webpki-root-certs")]
        {
            // Add webpki root certificates (in addition to the ones provided by the system). Useful
            // when an app runs on bare-bones systems like Docker images based on Alpine or
            // Debian-slim for example. To stay secure such an app must be frequently updated.
            client_builder = client_builder.tls_certs_merge(
                webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().map(|c| {
                    reqwest::Certificate::from_der(c)
                        .expect("webpki root certs should parse correctly")
                }),
            );
        }

        let client = client_builder.build()?;

        let jwks_url = match vertical {
            Vertical::Consumer => format!("/v1/sessions/jwks/{project_id}"),
            Vertical::B2B => format!("/v1/b2b/sessions/jwks/{project_id}"),
        };

        Ok(Self {
            client,
            project_id: project_id.to_string(),
            base_url,
            jwks_url,
            jwks: Arc::new(Mutex::new(None)),
        })
    }

    async fn fetch_jwks(&self) -> crate::Result<Jwks> {
        let mut cache = self.jwks.lock().await;
        let now = Instant::now();

        if let Some((timestamp, jwks)) = &*cache {
            if now.duration_since(*timestamp) < Duration::from_secs(300) {
                return Ok(jwks.clone());
            }
        }

        // Fetch new JWKS
        let new_jwks = self
            .send::<_, Jwks>(crate::Request {
                method: http::Method::GET,
                path: self.jwks_url.clone(),
                body: (),
            })
            .await
            .map_err(|_| crate::Error::FetchJwks)?;

        *cache = Some((now, new_jwks.clone()));

        Ok(new_jwks)
    }

    pub async fn fetch_jwk(&self, kid: &str) -> crate::Result<Jwk> {
        let jwks = self.fetch_jwks().await?;
        let jwk = jwks
            .keys
            .iter()
            .find(|key| key.kid == kid)
            .ok_or_else(|| crate::Error::JwkNotFound(kid.to_string()))?;
        Ok(jwk.clone())
    }

    pub(crate) async fn fetch_mldsa44_key(&self, kid: &str) -> crate::Result<ParsedPublicKey> {
        let jwks = self.fetch_jwks().await?;
        jwks.mldsa44_keys
            .get(kid)
            .cloned()
            .ok_or_else(|| crate::Error::JwkNotFound(kid.to_string()))
    }

    pub async fn send<Req, Res>(&self, req: crate::Request<Req>) -> crate::Result<Res>
    where
        Req: Serialize + std::fmt::Debug + std::marker::Send,
        Res: DeserializeOwned + std::fmt::Debug,
    {
        validate_path(&req.method, &req.path)?;
        let url = self.base_url.join(&req.path)?;
        let req = self.client.request(req.method, url).json(&req.body);

        tracing::debug!({ req = ?req }, "send Stytch request");
        let res = req.send().await?;

        if res.status().is_success() {
            let body = res.json().await?;
            tracing::debug!({ ?body }, "Stytch response success");
            Ok(body)
        } else {
            let err = res.json::<crate::ErrorResponse>().await?;
            tracing::debug!({ ?err }, "Stytch response error");
            Err(crate::Error::Response(err))
        }
    }

    fn base_url(project_id: &str) -> reqwest::Url {
        if project_id.starts_with("project-live-") {
            reqwest::Url::parse(LIVE_URL).unwrap()
        } else {
            reqwest::Url::parse(TEST_URL).unwrap()
        }
    }
}

const MAX_DECODE_LAYERS: usize = 5;

fn validate_path(method: &http::Method, path: &str) -> crate::Result<()> {
    let invalid = || crate::Error::InvalidPath(path.to_string());

    if path
        .bytes()
        .any(|b| b == b'\\' || b == b'#' || b.is_ascii_control())
    {
        return Err(invalid());
    }

    let route = if method == http::Method::GET {
        match path.split_once('?') {
            Some((route, query)) => {
                if query.contains(['/', '?']) {
                    return Err(invalid());
                }
                route
            }
            None => path,
        }
    } else {
        if path.contains('?') {
            return Err(invalid());
        }
        path
    };

    if route.split('/').all(segment_is_valid) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn segment_is_valid(segment: &str) -> bool {
    let mut layer: Vec<u8> = segment.as_bytes().to_vec();
    for _ in 0..MAX_DECODE_LAYERS {
        if layer == b"." || layer == b".." {
            return false;
        }
        if layer
            .iter()
            .any(|b| matches!(b, b'/' | b'\\' | b'?' | b'#'))
        {
            return false;
        }
        let decoded: Vec<u8> = percent_encoding::percent_decode(&layer).collect();
        if decoded == layer {
            return true;
        }
        layer = decoded;
    }
    false
}

#[cfg(test)]
impl Client {
    pub(crate) async fn with_cached_jwks(project_id: &str, jwks_json: &str) -> crate::Result<Self> {
        let client = Client::new(project_id, "secret-test-unused")?;
        let jwks: Jwks = serde_json::from_str(jwks_json).map_err(|_| crate::Error::FetchJwks)?;
        *client.jwks.lock().await = Some((Instant::now(), jwks));
        Ok(client)
    }
}

impl From<reqwest::Error> for crate::Error {
    fn from(err: reqwest::Error) -> crate::Error {
        crate::Error::Other(Box::new(err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::io::{Read, Write};

    const MALFORMED_IDS: &[&str] = &[
        "../x",
        "..",
        ".",
        "a/../b",
        "%2e%2e",
        "%2E%2E",
        "%2e%2e/x",
        ".%2e",
        "%252e%252e",
        "%252e%252e/x",
        "%25252e%25252e/x",
        "%25%32%65%25%32%65",
        "%25%32%65%25%32%65/x",
        "a%2Fb",
        "a%252Fb",
        "a%5Cb",
        "a%3Fb",
        "a%23b",
        "%2525252525252e",
        "a#b",
        "a\\b",
        ".\t.",
        ".\n.",
    ];

    #[test]
    fn rejects_malformed_paths() {
        for id in MALFORMED_IDS {
            for method in [http::Method::GET, http::Method::DELETE, http::Method::POST] {
                let path = format!("/v1/b2b/organizations/{id}/members");
                assert!(
                    matches!(
                        validate_path(&method, &path),
                        Err(crate::Error::InvalidPath(_))
                    ),
                    "expected {method} {path:?} to be rejected"
                );
                let path = format!("/v1/b2b/organizations/{id}");
                assert!(
                    validate_path(&method, &path).is_err(),
                    "expected {method} {path:?} to be rejected"
                );
            }
        }
    }

    #[test]
    fn rejects_malformed_paths_with_query_strings() {
        let get = http::Method::GET;
        assert!(validate_path(&get, "/v1/users/..?a=b").is_err());
        assert!(validate_path(&get, "/v1/users/%2e%2e?a=b").is_err());
        assert!(validate_path(&get, "/v1/users/x?a/b").is_err());
        assert!(validate_path(&get, "/v1/users/x?a=b?c").is_err());
        assert!(validate_path(&get, "/v1/users/x?a=b#c").is_err());
        assert!(validate_path(&http::Method::DELETE, "/v1/users/x?a=b").is_err());
        assert!(validate_path(&http::Method::PUT, "/v1/b2b/scim/o/connections/c?a=b").is_err());
    }

    #[test]
    fn allows_normal_paths() {
        let paths = [
            "/v1/users/user-test-123",
            "/v1/b2b/organizations/organization-test-1/members/member-test-2",
            "/v1/users/a.b",
            "/v1/users/a%2Eb",
            "/v1/users/a%20b/x.y",
            "/v1/users/a%2Bb%40c",
            "/v1/users/...",
            "/v1/sessions/jwks/project-test-123",
        ];
        for path in paths {
            for method in [http::Method::GET, http::Method::DELETE, http::Method::POST] {
                assert!(
                    validate_path(&method, path).is_ok(),
                    "expected {method} {path:?} to be allowed"
                );
            }
        }
        let get = http::Method::GET;
        assert!(validate_path(&get, "/v1/users/user-test-123?user_id=user-test-123").is_ok());
        assert!(validate_path(&get, "/v1/users/user-test-123?a=..%2F..%2Fb").is_ok());
        assert!(validate_path(&get, "/v1/b2b/sessions?organization_id=o&member_id=m").is_ok());
    }

    fn local_server() -> (reqwest::Url, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let line = head.lines().next().unwrap_or_default().to_string();
                let _ = tx.send(line);
                let _ = stream.write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                );
            }
        });
        let url = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
        (url, rx)
    }

    #[tokio::test]
    async fn generated_endpoints_do_not_send_malformed_paths() {
        let (base_url, rx) = local_server();
        let client =
            Client::new_with_base_url("project-test-1", "secret", base_url, Vertical::Consumer)
                .unwrap();
        let users = crate::consumer::users::Users::new(client.clone());

        for id in ["..", ".", "%2e%2e", "../x"] {
            let res = users
                .delete(crate::consumer::users::DeleteRequest {
                    user_id: id.to_string(),
                })
                .await;
            assert!(
                matches!(res, Err(crate::Error::InvalidPath(_))),
                "delete {id:?}: {res:?}"
            );
            let res = users
                .get(crate::consumer::users::GetRequest {
                    user_id: id.to_string(),
                })
                .await;
            assert!(
                matches!(res, Err(crate::Error::InvalidPath(_))),
                "get {id:?}: {res:?}"
            );
        }
        let members = crate::b2b::organizations_members::Members::new(client.clone());
        let res = members
            .delete(crate::b2b::organizations_members::DeleteRequest {
                organization_id: "org-x".to_string(),
                member_id: "..".to_string(),
            })
            .await;
        assert!(matches!(res, Err(crate::Error::InvalidPath(_))), "{res:?}");
        assert!(rx.try_recv().is_err(), "a malformed request was sent");

        let _ = users
            .delete(crate::consumer::users::DeleteRequest {
                user_id: "user-test-123".to_string(),
            })
            .await;
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            "DELETE /v1/users/user%2Dtest%2D123 HTTP/1.1"
        );
    }

    #[tokio::test]
    async fn test_jwks_refreshes_after_300_seconds() -> crate::Result<()> {
        let project_id = match env::var("STYTCH_PROJECT_ID") {
            Ok(val) => val,
            Err(_) => {
                eprintln!("Skipping test: STYTCH_PROJECT_ID not set");
                return Ok(());
            }
        };

        let secret = match env::var("STYTCH_SECRET") {
            Ok(val) => val,
            Err(_) => {
                eprintln!("Skipping test: STYTCH_SECRET not set");
                return Ok(());
            }
        };

        let client = Client::new(&project_id, &secret)?;
        let first_jwks = client.fetch_jwks().await?;

        // Simulate 300 seconds passing
        {
            let mut cache = client.jwks.lock().await;
            if let Some((timestamp, _)) = cache.as_mut() {
                *timestamp = Instant::now() - Duration::from_secs(301);
            }
        }

        // Fetch JWKS again after expiration
        let refreshed_jwks = client.fetch_jwks().await?;

        // It's hard to make any great assertion here because JWKS only expire every six months.
        // We're not going to write a unit test that sleeps for six months :)
        // Instead, let's just check that the kty and alg match expected values.
        assert_eq!(first_jwks.keys[0].kty, refreshed_jwks.keys[0].kty);
        assert_eq!(first_jwks.keys[0].alg, refreshed_jwks.keys[0].alg);

        Ok(())
    }

    const TEST_PROJECT_ID: &str = "project-test-00000000-0000-0000-0000-000000000000";
    const TEST_RSA_PRIVATE_KEY_DER: &[u8] = include_bytes!("testdata/test_rsa_key.der");
    const TEST_RSA_N: &str = "xTfjyatP0P8ME9fpLiyqF-I-r-riE1S4kQWt67jFzxfOGx5H3XqlydEi8V67JwjxJ_Znu9kvULmcywn5ScEocNvUiQo24ALHq-Kp70t4cjEIPhAMBlgP4wWw6Wcb0F-3UW_E98Rxa0z_F12g8cy-KY7oYdrDX0WnRtQwyobZWHFKR-vY2MPjtMaLC7-wj3Mv1LzERjBHQn3MhGjn_7gf3sAVrOQghQwPf1i4G4Hx4Vu-4bC6zPvWeEY0hDRaisEUY1A54YhMLeXOFeiFx8Q-iI98zpUNnVZnV8ynCPxi98c88Fmo879B6ApHn0IwrciDWFrmNlgNxRVpmfAOoq22nw";

    // A JWKS with one RSA key and one ML-DSA-44 (AKP) key, which has no `n` or `e`.
    fn mixed_jwks_json() -> String {
        format!(
            r#"{{"keys": [
                {{"kty": "RSA", "kid": "rsa-kid", "alg": "RS256", "n": "{TEST_RSA_N}", "e": "AQAB"}},
                {{"kty": "AKP", "kid": "akp-kid", "alg": "ML-DSA-44", "pub": "AAAA"}}
            ]}}"#
        )
    }

    async fn client_with_jwks(jwks_json: &str) -> crate::Result<Client> {
        Client::with_cached_jwks(TEST_PROJECT_ID, jwks_json).await
    }

    fn sign_rs256(kid: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = serde_json::json!({
            "aud": [TEST_PROJECT_ID],
            "iss": format!("stytch.com/{TEST_PROJECT_ID}"),
            "sub": "m2m-client-test",
            "iat": now,
            "nbf": now,
            "exp": now + 300,
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some(kid.to_string());
        let key = jsonwebtoken::EncodingKey::from_rsa_der(TEST_RSA_PRIVATE_KEY_DER);
        jsonwebtoken::encode(&header, &claims, &key).unwrap()
    }

    #[tokio::test]
    async fn test_rs256_token_verifies_when_jwks_contains_unknown_key_type() -> crate::Result<()> {
        let client = client_with_jwks(&mixed_jwks_json()).await?;
        let token = sign_rs256("rsa-kid");

        let claims = crate::shared::jwt_helpers::authenticate_jwt(&client, &token, None)
            .await
            .expect("RS256 token should verify");
        assert_eq!(claims.reserved_claims["sub"], "m2m-client-test");

        Ok(())
    }

    #[tokio::test]
    async fn test_kid_of_unusable_key_is_not_found() -> crate::Result<()> {
        let client = client_with_jwks(&mixed_jwks_json()).await?;

        match client.fetch_jwk("akp-kid").await {
            Err(crate::Error::JwkNotFound(kid)) => assert_eq!(kid, "akp-kid"),
            other => panic!("expected JwkNotFound, got {other:?}"),
        }

        Ok(())
    }

    #[tokio::test]
    async fn test_jwks_with_only_unusable_keys_parses_to_no_keys() -> crate::Result<()> {
        let jwks_json = r#"{"keys": [
            {"kty": "AKP", "kid": "akp-kid", "alg": "ML-DSA-44", "pub": "AAAA"},
            {"kty": "EC", "kid": "ec-kid", "crv": "P-256", "x": "AAAA", "y": "AAAA"}
        ]}"#;
        let client = client_with_jwks(jwks_json).await?;

        match client.fetch_jwk("akp-kid").await {
            Err(crate::Error::JwkNotFound(kid)) => assert_eq!(kid, "akp-kid"),
            other => panic!("expected JwkNotFound, got {other:?}"),
        }

        Ok(())
    }

    #[test]
    fn test_key_without_kty_is_dropped() {
        let jwks_json = format!(
            r#"{{"keys": [
                {{"kty": "RSA", "kid": "rsa-kid", "alg": "RS256", "n": "{TEST_RSA_N}", "e": "AQAB"}},
                {{"kid": "no-kty-kid", "alg": "RS256", "n": "{TEST_RSA_N}", "e": "AQAB"}}
            ]}}"#
        );
        let jwks: Jwks = serde_json::from_str(&jwks_json).expect("JWKS should parse");

        let kids: Vec<&str> = jwks.keys.iter().map(|key| key.kid.as_str()).collect();
        assert_eq!(kids, vec!["rsa-kid"]);
    }

    const FIXTURES: &str = include_str!("testdata/mldsa44_fixtures.json");
    const FIXTURE_RSA_KID: &str = "jwk-test-rsa-22222222-2222-2222-2222-222222222222";
    const FIXTURE_AKP_KID: &str = "jwk-test-akp-33333333-3333-3333-3333-333333333333";

    fn fixture_jwks_json() -> String {
        let fixtures: serde_json::Value = serde_json::from_str(FIXTURES).unwrap();
        fixtures["jwks"].to_string()
    }

    #[test]
    fn test_fixture_jwks_splits_rsa_and_mldsa44_keys() {
        let jwks: Jwks = serde_json::from_str(&fixture_jwks_json()).expect("JWKS should parse");

        let rsa_kids: Vec<&str> = jwks.keys.iter().map(|key| key.kid.as_str()).collect();
        assert_eq!(rsa_kids, vec![FIXTURE_RSA_KID]);
        let mldsa44_kids: Vec<&str> = jwks.mldsa44_keys.keys().map(String::as_str).collect();
        assert_eq!(mldsa44_kids, vec![FIXTURE_AKP_KID]);
    }

    #[tokio::test]
    async fn test_key_tables_do_not_share_kids() -> crate::Result<()> {
        let client = client_with_jwks(&fixture_jwks_json()).await?;

        assert!(matches!(
            client.fetch_jwk(FIXTURE_AKP_KID).await,
            Err(crate::Error::JwkNotFound(_))
        ));
        assert!(matches!(
            client.fetch_mldsa44_key(FIXTURE_RSA_KID).await,
            Err(crate::Error::JwkNotFound(_))
        ));
        assert!(client.fetch_jwk(FIXTURE_RSA_KID).await.is_ok());
        assert!(client.fetch_mldsa44_key(FIXTURE_AKP_KID).await.is_ok());

        Ok(())
    }

    #[test]
    fn test_unusable_akp_keys_are_dropped() {
        let fixtures: serde_json::Value = serde_json::from_str(FIXTURES).unwrap();
        let good = fixtures["jwks"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["kid"] == FIXTURE_AKP_KID)
            .unwrap()
            .clone();
        let good_pub = good["pub"].as_str().unwrap();

        let mut wrong_alg = good.clone();
        wrong_alg["kid"] = "wrong-alg".into();
        wrong_alg["alg"] = "ML-DSA-65".into();
        let mut no_alg = good.clone();
        no_alg["kid"] = "no-alg".into();
        no_alg.as_object_mut().unwrap().remove("alg");
        let mut short_pub = good.clone();
        short_pub["kid"] = "short-pub".into();
        short_pub["pub"] = good_pub[..good_pub.len() - 4].into();
        let mut padded_pub = good.clone();
        padded_pub["kid"] = "padded-pub".into();
        padded_pub["pub"] = format!("{good_pub}==").into();
        let mut no_pub = good.clone();
        no_pub["kid"] = "no-pub".into();
        no_pub.as_object_mut().unwrap().remove("pub");
        let mut no_kid = good.clone();
        no_kid.as_object_mut().unwrap().remove("kid");

        let jwks_json = serde_json::json!({
            "keys": [good, wrong_alg, no_alg, short_pub, padded_pub, no_pub, no_kid]
        });
        let jwks: Jwks = serde_json::from_value(jwks_json).expect("JWKS should parse");

        let mldsa44_kids: Vec<&str> = jwks.mldsa44_keys.keys().map(String::as_str).collect();
        assert_eq!(mldsa44_kids, vec![FIXTURE_AKP_KID]);
        assert!(jwks.keys.is_empty());
    }
}

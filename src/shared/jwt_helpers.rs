use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, EncodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum JWTError {
    #[error("JWT too old")]
    TooOld,

    #[error("JWT missing '{0}' field")]
    MissingField(String),

    #[error(transparent)]
    Decode(#[from] jsonwebtoken::errors::Error),

    #[error("Payload format invalid")]
    PayloadFormat,

    #[error(transparent)]
    Other(#[from] Box<dyn std::error::Error + Send + Sync>),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GenericClaims {
    pub reserved_claims: HashMap<String, Value>,
    pub untyped_claims: HashMap<String, Value>,
}

pub async fn authenticate_jwt(
    http_client: &crate::client::Client,
    jwt: &str,
    max_token_age_seconds: Option<u64>,
) -> std::result::Result<GenericClaims, JWTError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| JWTError::Other(Box::new(e)))?
        .as_secs();

    let payload = match raw_header(jwt) {
        Some(header) if header.alg == MLDSA44_ALG => {
            decode_mldsa44(http_client, jwt, header.kid).await?
        }
        _ => decode_rs256(http_client, jwt).await?,
    };

    if let Some(max_age) = max_token_age_seconds {
        if let Some(iat) = payload["iat"].as_u64() {
            if now - iat >= max_age {
                return Err(JWTError::TooOld);
            }
        } else {
            return Err(JWTError::MissingField("iat".to_string()));
        }
    }

    let reserved_claim_keys = &["aud", "exp", "iat", "iss", "jti", "nbf", "sub"];
    if let Value::Object(map) = &payload {
        Ok(GenericClaims {
            reserved_claims: map
                .iter()
                .filter_map(|(k, v)| {
                    if reserved_claim_keys.contains(&k.as_str()) {
                        Some((k.clone(), v.clone()))
                    } else {
                        None
                    }
                })
                .collect(),
            untyped_claims: map
                .iter()
                .filter_map(|(k, v)| {
                    if !reserved_claim_keys.contains(&k.as_str()) {
                        Some((k.clone(), v.clone()))
                    } else {
                        None
                    }
                })
                .collect(),
        })
    } else {
        Err(JWTError::PayloadFormat)
    }
}

const MLDSA44_ALG: &str = "ML-DSA-44";

#[derive(Deserialize)]
struct RawHeader {
    alg: String,
    kid: Option<String>,
}

// jsonwebtoken's decode_header rejects every alg it has no Algorithm variant for, ML-DSA-44 included.
fn raw_header(jwt: &str) -> Option<RawHeader> {
    let header = jwt.split('.').next()?;
    let header = URL_SAFE_NO_PAD.decode(header).ok()?;
    serde_json::from_slice(&header).ok()
}

fn claims_validation(alg: Algorithm, project_id: &str) -> Validation {
    let mut validation = Validation::new(alg);
    validation.set_audience(&[project_id]);
    validation.set_issuer(&[format!("stytch.com/{project_id}")]);
    validation.set_required_spec_claims(&["exp", "nbf", "aud", "iss"]);
    validation.validate_nbf = true;
    validation
}

async fn decode_rs256(
    http_client: &crate::client::Client,
    jwt: &str,
) -> std::result::Result<Value, JWTError> {
    let kid = decode_header(jwt)
        .map_err(|e| JWTError::Other(Box::new(e)))?
        .kid
        .ok_or(JWTError::MissingField("kid".to_string()))?;
    let jwk = http_client
        .fetch_jwk(&kid)
        .await
        .map_err(|e| JWTError::Other(Box::new(e)))?;
    let decoding_key = DecodingKey::from_rsa_components(&jwk.n, &jwk.e)?;

    let validation = claims_validation(Algorithm::RS256, &http_client.project_id);
    Ok(decode::<Value>(jwt, &decoding_key, &validation)?.claims)
}

async fn decode_mldsa44(
    http_client: &crate::client::Client,
    jwt: &str,
    kid: Option<String>,
) -> std::result::Result<Value, JWTError> {
    let kid = kid.ok_or(JWTError::MissingField("kid".to_string()))?;
    let public_key = http_client
        .fetch_mldsa44_key(&kid)
        .await
        .map_err(|e| JWTError::Other(Box::new(e)))?;

    let (signing_input, signature) = jwt
        .rsplit_once('.')
        .ok_or_else(|| decode_error(ErrorKind::InvalidToken))?;
    let (_, payload) = signing_input
        .split_once('.')
        .ok_or_else(|| decode_error(ErrorKind::InvalidToken))?;
    if payload.contains('.') {
        return Err(decode_error(ErrorKind::InvalidToken));
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| decode_error(ErrorKind::InvalidSignature))?;
    public_key
        .verify_sig(signing_input.as_bytes(), &signature)
        .map_err(|_| decode_error(ErrorKind::InvalidSignature))?;

    validate_claims(payload, &http_client.project_id)
}

fn decode_error(kind: ErrorKind) -> JWTError {
    JWTError::Decode(kind.into())
}

// jsonwebtoken cannot verify ML-DSA-44 and keeps its claim validation private, so the verified
// payload is re-signed with a throwaway HS256 key and decoded with the same Validation as RS256.
fn validate_claims(payload: &str, project_id: &str) -> std::result::Result<Value, JWTError> {
    let mut secret = [0u8; 32];
    aws_lc_rs::rand::fill(&mut secret).map_err(|e| JWTError::Other(Box::new(e)))?;

    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let signing_input = format!("{header}.{payload}");
    let signature = jsonwebtoken::crypto::sign(
        signing_input.as_bytes(),
        &EncodingKey::from_secret(&secret),
        Algorithm::HS256,
    )?;
    let token = format!("{signing_input}.{signature}");

    let validation = claims_validation(Algorithm::HS256, project_id);
    Ok(decode::<Value>(token, &DecodingKey::from_secret(&secret), &validation)?.claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        KeyPair, PqdsaKeyPair, RsaKeyPair, ML_DSA_44_SIGNING, RSA_PKCS1_SHA256,
    };
    use serde_json::json;

    const FIXTURES: &str = include_str!("../testdata/mldsa44_fixtures.json");
    const RSA_KID: &str = "jwk-test-rsa-22222222-2222-2222-2222-222222222222";
    const AKP_KID: &str = "jwk-test-akp-33333333-3333-3333-3333-333333333333";

    struct Fixtures {
        json: Value,
        project_id: String,
    }

    impl Fixtures {
        fn load() -> Self {
            let json: Value = serde_json::from_str(FIXTURES).unwrap();
            let project_id = json["project_id"].as_str().unwrap().to_string();
            Fixtures { json, project_id }
        }

        async fn client(&self) -> crate::client::Client {
            crate::client::Client::with_cached_jwks(
                &self.project_id,
                &self.json["jwks"].to_string(),
            )
            .await
            .unwrap()
        }

        fn mldsa44_key_pair(&self) -> PqdsaKeyPair {
            let seed = URL_SAFE_NO_PAD
                .decode(
                    self.json["private_keys"]["mldsa44_seed_b64url"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
            PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seed).unwrap()
        }

        fn rsa_key_pair(&self) -> RsaKeyPair {
            let pem = self.json["private_keys"]["rsa_pkcs8_pem"].as_str().unwrap();
            let body: String = pem
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(body)
                .unwrap();
            RsaKeyPair::from_pkcs8(&der).unwrap()
        }

        fn sign(&self, alg: &str, kid: &str, claims: &Value) -> String {
            let header = json!({"alg": alg, "kid": kid, "typ": "JWT"});
            let signing_input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header.to_string()),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            );
            let signature = match alg {
                MLDSA44_ALG => {
                    let key_pair = self.mldsa44_key_pair();
                    let mut signature = vec![0; ML_DSA_44_SIGNING.signature_len()];
                    let len = key_pair
                        .sign(signing_input.as_bytes(), &mut signature)
                        .unwrap();
                    signature.truncate(len);
                    signature
                }
                "RS256" => {
                    let key_pair = self.rsa_key_pair();
                    let mut signature = vec![0; key_pair.public_modulus_len()];
                    key_pair
                        .sign(
                            &RSA_PKCS1_SHA256,
                            &SystemRandom::new(),
                            signing_input.as_bytes(),
                            &mut signature,
                        )
                        .unwrap();
                    signature
                }
                _ => unreachable!(),
            };
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
        }
    }

    fn outcome(result: &std::result::Result<GenericClaims, JWTError>) -> String {
        match result {
            Ok(_) => "ok".to_string(),
            Err(JWTError::Decode(e)) => match e.kind() {
                ErrorKind::ExpiredSignature => "expired".to_string(),
                ErrorKind::ImmatureSignature => "not_yet_valid".to_string(),
                ErrorKind::InvalidSignature => "bad_signature".to_string(),
                ErrorKind::InvalidAudience | ErrorKind::InvalidIssuer => "bad_claims".to_string(),
                ErrorKind::MissingRequiredClaim(claim) => format!("missing {claim}"),
                other => format!("decode error {other:?}"),
            },
            Err(JWTError::Other(e)) => match e.downcast_ref::<crate::Error>() {
                Some(crate::Error::JwkNotFound(_)) => "unknown_kid".to_string(),
                _ => format!("other error {e:?}"),
            },
            Err(JWTError::TooOld) => "too_old".to_string(),
            Err(JWTError::MissingField(field)) => format!("missing {field}"),
            Err(e) => format!("error {e:?}"),
        }
    }

    #[test]
    fn test_fixture_seed_matches_published_key() {
        let fixtures = Fixtures::load();
        let published = fixtures.json["jwks"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["kid"] == AKP_KID)
            .unwrap()["pub"]
            .as_str()
            .unwrap()
            .to_string();
        let derived = URL_SAFE_NO_PAD.encode(fixtures.mldsa44_key_pair().public_key().as_ref());
        assert_eq!(derived, published);
    }

    #[tokio::test]
    async fn test_fixture_tokens_give_expected_outcomes() {
        let fixtures = Fixtures::load();
        let client = fixtures.client().await;
        let tokens = fixtures.json["tokens"].as_object().unwrap();
        assert_eq!(tokens.len(), 10);

        for (name, case) in tokens {
            let token = case["token"].as_str().unwrap();
            // The alg/key mismatch tokens carry genuine signatures; only the key-table lookup
            // rejects them.
            let expected = match case["expect"].as_str().unwrap() {
                "reject" => "unknown_kid",
                expected => expected,
            };
            let result = authenticate_jwt(&client, token, None).await;
            assert_eq!(outcome(&result), expected, "{name}");
        }
    }

    #[tokio::test]
    async fn test_mldsa44_claims_are_returned() {
        let fixtures = Fixtures::load();
        let client = fixtures.client().await;
        let token = fixtures.json["tokens"]["valid_mldsa"]["token"]
            .as_str()
            .unwrap();

        let claims = authenticate_jwt(&client, token, None).await.unwrap();

        assert_eq!(
            claims.reserved_claims["sub"],
            "m2m-client-test-55555555-5555-5555-5555-555555555555"
        );
        assert_eq!(claims.untyped_claims["scope"], "read:users write:users");
        assert!(!claims.untyped_claims.contains_key("aud"));
    }

    #[tokio::test]
    async fn test_m2m_authenticate_token_accepts_mldsa44() {
        let fixtures = Fixtures::load();
        let m2m = crate::consumer::m2m::M2M::new(fixtures.client().await);
        let token = fixtures.json["tokens"]["valid_mldsa"]["token"]
            .as_str()
            .unwrap();

        let response = m2m
            .authenticate_token(crate::consumer::m2m::AuthenticateTokenRequest {
                access_token: token.to_string(),
                required_scopes: Some(vec!["read:users".to_string()]),
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(
            response.client_id,
            "m2m-client-test-55555555-5555-5555-5555-555555555555"
        );
        assert_eq!(response.scopes, vec!["read:users", "write:users"]);
    }

    #[test]
    fn test_mldsa44_token_is_not_parsed_by_decode_header() {
        let fixtures = Fixtures::load();
        let token = fixtures.json["tokens"]["valid_mldsa"]["token"]
            .as_str()
            .unwrap();

        assert!(decode_header(token).is_err());
        assert_eq!(raw_header(token).unwrap().alg, MLDSA44_ALG);
    }

    #[tokio::test]
    async fn test_malformed_mldsa44_tokens_are_rejected() {
        let fixtures = Fixtures::load();
        let client = fixtures.client().await;
        let token = fixtures.json["tokens"]["valid_mldsa"]["token"]
            .as_str()
            .unwrap();
        let (header, rest) = token.split_once('.').unwrap();
        let (payload, signature) = rest.split_once('.').unwrap();
        let no_kid_header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ML-DSA-44","typ":"JWT"}"#);

        let cases = [
            (format!("{header}.{payload}"), "decode error InvalidToken"),
            (
                format!("{header}.{payload}.x.{signature}"),
                "decode error InvalidToken",
            ),
            (format!("{header}.{payload}.{signature}="), "bad_signature"),
            (format!("{header}.{payload}."), "bad_signature"),
            (
                format!("{no_kid_header}.{payload}.{signature}"),
                "missing kid",
            ),
        ];
        for (token, expected) in cases {
            let result = authenticate_jwt(&client, &token, None).await;
            assert_eq!(outcome(&result), expected, "{token:.40}");
        }
    }

    #[tokio::test]
    async fn test_claim_checks_match_for_both_algorithms() {
        let fixtures = Fixtures::load();
        let client = fixtures.client().await;
        let project_id = fixtures.project_id.as_str();
        let issuer = format!("stytch.com/{project_id}");
        let now = jsonwebtoken::get_current_timestamp();
        let valid = || {
            json!({
                "aud": [project_id],
                "iss": issuer,
                "sub": "m2m-client-test",
                "iat": now,
                "nbf": now,
                "exp": now + 300,
            })
        };
        let with = |key: &str, value: Value| {
            let mut claims = valid();
            claims[key] = value;
            claims
        };
        let without = |key: &str| {
            let mut claims = valid();
            claims.as_object_mut().unwrap().remove(key);
            claims
        };

        let cases: Vec<(&str, Value, Option<u64>, &str)> = vec![
            ("valid", valid(), None, "ok"),
            (
                "aud as a string",
                with("aud", json!(project_id)),
                None,
                "ok",
            ),
            (
                "aud among others",
                with("aud", json!(["other", project_id])),
                None,
                "ok",
            ),
            (
                "wrong aud",
                with("aud", json!(["project-test-other"])),
                None,
                "bad_claims",
            ),
            ("missing aud", without("aud"), None, "missing aud"),
            (
                "wrong iss",
                with("iss", json!("stytch.com/other")),
                None,
                "bad_claims",
            ),
            ("missing iss", without("iss"), None, "missing iss"),
            ("expired", with("exp", json!(now - 120)), None, "expired"),
            (
                "expired within leeway",
                with("exp", json!(now - 30)),
                None,
                "ok",
            ),
            ("missing exp", without("exp"), None, "missing exp"),
            (
                "nbf in the future",
                with("nbf", json!(now + 3600)),
                None,
                "not_yet_valid",
            ),
            (
                "nbf within leeway",
                with("nbf", json!(now + 30)),
                None,
                "ok",
            ),
            ("missing nbf", without("nbf"), None, "missing nbf"),
            ("within max age", valid(), Some(60), "ok"),
            (
                "older than max age",
                with("iat", json!(now - 120)),
                Some(60),
                "too_old",
            ),
            (
                "missing iat with max age",
                without("iat"),
                Some(60),
                "missing iat",
            ),
        ];

        for (alg, kid) in [("RS256", RSA_KID), (MLDSA44_ALG, AKP_KID)] {
            for (name, claims, max_age, expected) in &cases {
                let token = fixtures.sign(alg, kid, claims);
                let result = authenticate_jwt(&client, &token, *max_age).await;
                assert_eq!(outcome(&result), *expected, "{alg}: {name}");
            }
        }
    }
}

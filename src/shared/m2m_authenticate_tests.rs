use crate::client::{Client, Jwk};
use crate::consumer::m2m::{AuthenticateTokenRequest, M2M};
use base64::Engine as _;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const PROJECT_ID: &str = "project-test-00000000-0000-0000-0000-000000000000";
const KID: &str = "jwk-test-1";
const N: &str = "38XaLg8aPX4Vw3NNYXkkp4jpncEyHVd-sZDB6EclbdbOglYtfaUFKnshWlnZKpGbBeVTxs4t7Eb8m3NPS3cl96aYqnR709Asfny6viOkdkrPB8fPVva-D6YcnG73FTzZK-Z6vN1k40zCjB-JG3Np5-G3-iJVCIZA7ITZyr1O3geLrTVFNjlGx6Xk8_Nf0tjaOLhuLqOFaE77qybkSYhZgb-uKmZ6IoutOgRqsWLryxMJK6wtRNfp4oQJtacaivHx-hgbvnYNzB2VF4br16HYZIR3dnnmL3aDMhJ8W-5_enkjDDrZzh5Huaz-P3RvHj-Nz8jbFdLWfLeO5Nhg6PmTBQ";
const PRIVATE_KEY_DER_B64: &str = "MIIEowIBAAKCAQEA38XaLg8aPX4Vw3NNYXkkp4jpncEyHVd+sZDB6EclbdbOglYtfaUFKnshWlnZKpGbBeVTxs4t7Eb8m3NPS3cl96aYqnR709Asfny6viOkdkrPB8fPVva+D6YcnG73FTzZK+Z6vN1k40zCjB+JG3Np5+G3+iJVCIZA7ITZyr1O3geLrTVFNjlGx6Xk8/Nf0tjaOLhuLqOFaE77qybkSYhZgb+uKmZ6IoutOgRqsWLryxMJK6wtRNfp4oQJtacaivHx+hgbvnYNzB2VF4br16HYZIR3dnnmL3aDMhJ8W+5/enkjDDrZzh5Huaz+P3RvHj+Nz8jbFdLWfLeO5Nhg6PmTBQIDAQABAoIBAAG+Zw5ZbZQ4GAK4/2V4jhmq6ymHC8htwGqxNmM3sFBHgb5DRKeusjhPOe0Cnge2ZCjEgJ9TR2LvEXqp1RIN+iMQm2G/3NOQOW1WgUmh00WQT9+yjDUtx0DHXYBPxXSKNlkHIUK46PENtC0z9U7cJ3s4NF8dhsZO7lEv63CO6OWGOGVIzdddDz2VCYAzAWQb0MVpUgbDWRqgKaivZI/Agdf6PhjhYXG3MBOCmZTbyuLgDuM08toGqEKlc9zE51IF2U39QnIIdqNRT2RjEkIbHA4ZigW4nn3VMtTR3M9NgspL+G0OM9Ckyj/T06OjFBcQSUegU8ert2BFVDMfigZ8v3sCgYEA+KDUlNN489YmamvJmAoVsM/aGCpK3/cIfxuETRlj42LnYhhl+3WVdW5uaUJzBxCQo4ZvsmXuwfl3yUzaUMh2bcXOptzZQKEoKxgaD1phlugE6awOXqPr+VmCP2GgSr1L8HQ016KPlDpoETfFubnKtuKwfwWcnW57+xR6JulizHcCgYEA5mhcg/0+Pd519odO1E8ZpDU93BDKZsvsEJAcRrYZIoQPDH9XM+M7zHlJ93qUY4Q/2MFW6vfRza3w+l7kTZTIJbH5VfTbX/MxaVj4ixgPZrnoNWLWF/xh9A50DUYjQB0wpR8nAcvP0epnOsur1nSPInYwkWZVE+rwzWJRuHTMx2MCgYEAiUWDGYiIx1f9bdSFQYSP5UddSupO3Mkvz74Jlefm1qzMw8Rkyilpk6SdIVCm4cerlB2tnfnZkQ+Dq4jbIK8NdB46srZM3Podi22LNd7Y8tC3paxxYp9usgVRfF0SezF4tBH0+vmt/FEjFB6O9LQ30DHo8LjQd7uAiGgN6V4CRpECgYBQavhvcQI6YdzWUN+opnsSnyqaFpouStp35XSZEZGwRFtkR0XObG9ArMyuPfBw04XdR43osNpfaWiEWn5gvZ8l2Ppnj/DJin4igNUu5xTpC9YKXBbRhFtD7Y9/2o0PIaEK4Naif9pnL+Mb2F5/mWsj4hCNjyP+sa+eX8SaFtoqdQKBgHOjlCRB8HXnd0FRCm+eT+95/NR+K6yv2g2luqnNUSsbr0U0DtGHqojzat/+8JL5rwy87ufmwFNj+Lx72x/0My41WLZesqEDgYmNIl11oo+aQp/rrNrIEYtHMsarPa03od47Yay9ijqQkAb9Vpk6xiZmB2xkrxd+w4szp/rfpQnE";

async fn m2m() -> M2M {
    let client = Client::new(PROJECT_ID, "secret").unwrap();
    client
        .seed_jwks_for_test(vec![Jwk {
            kty: "RSA".to_string(),
            kid: KID.to_string(),
            alg: "RS256".to_string(),
            n: N.to_string(),
            e: "AQAB".to_string(),
        }])
        .await;
    M2M::new(client)
}

fn sign(extra: Value) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = json!({
        "sub": "m2m-client-test-1",
        "aud": PROJECT_ID,
        "iss": format!("stytch.com/{PROJECT_ID}"),
        "iat": now,
        "exp": now + 3600,
        "scope": "read:users",
    });
    claims
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(KID.to_string());
    encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_der(
            &base64::engine::general_purpose::STANDARD
                .decode(PRIVATE_KEY_DER_B64)
                .unwrap(),
        ),
    )
    .unwrap()
}

fn request(token: String) -> AuthenticateTokenRequest {
    AuthenticateTokenRequest {
        access_token: token,
        required_scopes: Some(vec!["read:users".to_string()]),
        max_token_age_seconds: None,
        scope_authorization_func: None,
    }
}

#[tokio::test]
async fn m2m_token_is_accepted() {
    let res = m2m()
        .await
        .authenticate_token(request(sign(json!({}))))
        .await
        .unwrap();
    assert_eq!(res.client_id, "m2m-client-test-1");
    assert_eq!(res.scopes, vec!["read:users".to_string()]);
}

#[tokio::test]
async fn session_jwt_with_scope_claim_is_rejected() {
    let token = sign(json!({
        "https://stytch.com/session": {"id": "session-test-1"},
    }));
    let err = m2m()
        .await
        .authenticate_token(request(token))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        crate::Error::JWTError(crate::shared::jwt_helpers::JWTError::NotM2MToken)
    ));
}

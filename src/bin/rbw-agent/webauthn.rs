use anyhow::{ensure, Context as _};
use authenticator::{
    authenticatorservice::SignArgs,
    ctap2::server::{
        AuthenticationExtensionsClientInputs, PublicKeyCredentialDescriptor,
        UserVerificationRequirement,
    },
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use sha2::Digest as _;
#[cfg_attr(not(test), expect(dead_code, reason = "used from Task 7"))]
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    challenge: String,
    rp_id: Option<String>,
    allow_credentials: Vec<Credential>,
    timeout: Option<u64>,
    user_verification: Option<String>,
    #[serde(default)]
    extensions: Extensions,
}

#[cfg_attr(not(test), expect(dead_code, reason = "used from Task 7"))]
#[derive(serde::Deserialize)]
struct Credential {
    id: String,
    #[serde(rename = "type")]
    kind: String,
}

#[cfg_attr(not(test), expect(dead_code, reason = "used from Task 7"))]
#[derive(Default, serde::Deserialize)]
struct Extensions {
    appid: Option<String>,
}

#[cfg_attr(not(test), expect(dead_code, reason = "used from Task 7"))]
struct Authentication {
    args: SignArgs,
    client_data: Vec<u8>,
    timeout: std::time::Duration,
}

#[cfg_attr(not(test), expect(dead_code, reason = "used from Task 7"))]
fn decode(value: &str) -> anyhow::Result<Vec<u8>> {
    use base64::engine::{
        DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig,
    };
    GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
    .decode(value)
    .context("invalid base64url in WebAuthn challenge")
}

#[cfg_attr(not(test), expect(dead_code, reason = "used from Task 7"))]
fn prepare(
    ui_url: &str,
    challenge: serde_json::Value,
) -> anyhow::Result<Authentication> {
    let request: Request = serde_json::from_value(challenge)
        .context("invalid WebAuthn request from server")?;
    let url = url::Url::parse(ui_url).context("invalid web vault URL")?;
    let host = url.domain().context("WebAuthn requires a domain name")?;
    ensure!(
        url.scheme() == "https"
            || (url.scheme() == "http" && host == "localhost"),
        "WebAuthn requires HTTPS (except on localhost)"
    );
    let origin = url.origin().ascii_serialization();
    let rp_id = request.rp_id.unwrap_or_else(|| host.to_owned());
    // Require an exact match rather than accepting arbitrary domain suffixes
    // without a public suffix list. Use ui_url for split hosts.
    ensure!(
        rp_id == host,
        "WebAuthn relying party {rp_id} does not match the web vault host \
         {host}; if your web vault is served from a different host, set it \
         with `rbw config set ui_url`"
    );
    if let Some(appid) = &request.extensions.appid {
        let appid =
            url::Url::parse(appid).context("invalid WebAuthn AppID")?;
        ensure!(
            appid.origin() == url.origin(),
            "WebAuthn AppID must belong to the configured web vault origin"
        );
    }
    let challenge = decode(&request.challenge)?;
    ensure!(!challenge.is_empty(), "empty WebAuthn challenge");
    // Hash and submit exactly the same client data bytes.
    let client_data = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "origin": origin,
        "crossOrigin": false,
    }))?;
    ensure!(
        !request.allow_credentials.is_empty(),
        "WebAuthn 2FA requires registered credential IDs"
    );
    let allow_list = request
        .allow_credentials
        .into_iter()
        .map(|credential| {
            ensure!(
                credential.kind == "public-key",
                "unsupported WebAuthn credential type"
            );
            let id = decode(&credential.id)?;
            ensure!(!id.is_empty(), "empty WebAuthn credential ID");
            Ok(PublicKeyCredentialDescriptor {
                id,
                transports: vec![],
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let user_verification_req = match request.user_verification.as_deref() {
        Some("discouraged") => UserVerificationRequirement::Discouraged,
        Some("required") => UserVerificationRequirement::Required,
        Some("preferred") | None => UserVerificationRequirement::Preferred,
        Some(_) => {
            anyhow::bail!("invalid WebAuthn user verification requirement")
        }
    };
    Ok(Authentication {
        args: SignArgs {
            client_data_hash: sha2::Sha256::digest(&client_data).into(),
            origin,
            relying_party_id: rp_id,
            allow_list,
            user_verification_req,
            user_presence_req: true,
            extensions: AuthenticationExtensionsClientInputs {
                app_id: request.extensions.appid,
                ..Default::default()
            },
            pin: None,
            use_ctap1_fallback: false,
        },
        client_data,
        timeout: std::time::Duration::from_millis(
            request.timeout.unwrap_or(60_000).clamp(1_000, 120_000),
        ),
    })
}

#[cfg_attr(not(test), expect(dead_code, reason = "used from Task 7"))]
fn assertion_token(
    result: authenticator::SignResult,
    authentication: &Authentication,
) -> anyhow::Result<String> {
    let assertion = result.assertion;
    let credential = assertion
        .credentials
        .as_ref()
        .or_else(|| {
            (authentication.args.allow_list.len() == 1)
                .then(|| &authentication.args.allow_list[0])
        })
        .context("security key did not identify the credential")?;
    ensure!(
        authentication
            .args
            .allow_list
            .iter()
            .any(|allowed| allowed.id == credential.id),
        "security key returned an unrequested credential"
    );
    let id = URL_SAFE_NO_PAD.encode(&credential.id);
    let mut extensions = serde_json::Map::new();
    if let Some(appid) = result.extensions.app_id {
        extensions.insert("appid".into(), appid.into());
    }
    Ok(serde_json::json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "authenticatorData": URL_SAFE_NO_PAD.encode(assertion.auth_data.to_vec()),
            "clientDataJson": URL_SAFE_NO_PAD.encode(&authentication.client_data),
            "signature": URL_SAFE_NO_PAD.encode(assertion.signature),
            "userHandle": assertion.user.map(|user| URL_SAFE_NO_PAD.encode(user.id)),
        },
        "extensions": extensions,
    }).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn challenge() -> serde_json::Value {
        json!({
            "challenge": "AQIDBA", "rpId": "vault.example.com",
            "allowCredentials": [{"type": "public-key", "id": "BQYH"}],
            "userVerification": "discouraged",
            "extensions": {"appid": "https://vault.example.com/app-id.json"},
            "timeout": 60000,
        })
    }

    #[test]
    fn prepares_vaultwarden_request_and_hashes_exact_client_data() {
        let authentication =
            prepare("https://vault.example.com/path/", challenge()).unwrap();
        assert_eq!(authentication.args.relying_party_id, "vault.example.com");
        assert_eq!(authentication.args.allow_list[0].id, [5, 6, 7]);
        assert_eq!(
            authentication.args.user_verification_req,
            UserVerificationRequirement::Discouraged
        );
        assert!(authentication.args.user_presence_req);
        let data: serde_json::Value =
            serde_json::from_slice(&authentication.client_data).unwrap();
        assert_eq!(
            data,
            json!({
                "type": "webauthn.get", "challenge": "AQIDBA",
                "origin": "https://vault.example.com", "crossOrigin": false,
            })
        );
        let hash: [u8; 32] =
            sha2::Sha256::digest(&authentication.client_data).into();
        assert_eq!(authentication.args.client_data_hash, hash);
    }

    #[test]
    fn prepare_rejects_untrusted_origins_and_appids() {
        for url in [
            "http://vault.example.com",
            "https://evil.example",
            "file:///tmp/vault",
            "https://127.0.0.1",
        ] {
            assert!(prepare(url, challenge()).is_err(), "{url}");
        }
        for rp_id in [
            "example.com",
            "com",
            "evil.example",
            "vault.example.com.evil.example",
        ] {
            let mut request = challenge();
            request["rpId"] = rp_id.into();
            assert!(
                prepare("https://vault.example.com", request).is_err(),
                "{rp_id}"
            );
        }
        let mut request = challenge();
        request["extensions"]["appid"] =
            "https://evil.example/app-id.json".into();
        assert!(prepare("https://vault.example.com", request).is_err());
    }

    #[test]
    fn preserves_required_verification_and_bounds_timeout() {
        let mut request = challenge();
        request["userVerification"] = "required".into();
        request["timeout"] = u64::MAX.into();
        let authentication =
            prepare("https://vault.example.com", request).unwrap();
        assert_eq!(
            authentication.args.user_verification_req,
            UserVerificationRequirement::Required
        );
        assert_eq!(authentication.timeout.as_secs(), 120);
    }

    #[test]
    fn rejects_malformed_or_discoverable_requests() {
        for (key, value) in [
            ("challenge", json!("!invalid!")),
            ("challenge", json!("")),
            ("allowCredentials", json!([])),
            (
                "allowCredentials",
                json!([{"type": "public-key", "id": ""}]),
            ),
            (
                "allowCredentials",
                json!([{"type": "password", "id": "AQID"}]),
            ),
            ("userVerification", json!("ignore")),
        ] {
            let mut request = challenge();
            request[key] = value;
            assert!(
                prepare("https://vault.example.com", request).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn supports_padded_base64_and_default_rp_id() {
        let mut request = challenge();
        request["challenge"] = "AQIDBA==".into();
        request.as_object_mut().unwrap().remove("rpId");
        request["extensions"] = json!({});
        let authentication =
            prepare("https://vault.example.com:8443/path", request).unwrap();
        let data: serde_json::Value =
            serde_json::from_slice(&authentication.client_data).unwrap();
        assert_eq!(data["challenge"], "AQIDBA");
        assert_eq!(data["origin"], "https://vault.example.com:8443");
    }

    fn result() -> authenticator::SignResult {
        use authenticator::ctap2::{
            attestation::{
                AuthenticatorData, AuthenticatorDataFlags, Extension,
            },
            commands::get_assertion::{Assertion, GetAssertionResult},
            server::{
                AuthenticationExtensionsClientOutputs,
                AuthenticatorAttachment, RpIdHash,
            },
        };
        GetAssertionResult {
            assertion: Assertion {
                credentials: None,
                auth_data: AuthenticatorData {
                    rp_id_hash: RpIdHash::from(&[0; 32][..]).unwrap(),
                    flags: AuthenticatorDataFlags::USER_PRESENT,
                    counter: 1,
                    credential_data: None,
                    extensions: Extension::default(),
                },
                signature: vec![8, 9, 10],
                user: None,
            },
            attachment: AuthenticatorAttachment::CrossPlatform,
            extensions: AuthenticationExtensionsClientOutputs {
                app_id: Some(true),
                ..Default::default()
            },
        }
    }

    #[test]
    fn serializes_assertion_in_vaultwarden_wire_format() {
        let authentication =
            prepare("https://vault.example.com", challenge()).unwrap();
        let token: serde_json::Value = serde_json::from_str(
            &assertion_token(result(), &authentication).unwrap(),
        )
        .unwrap();
        assert_eq!(token["id"], "BQYH");
        assert_eq!(token["rawId"], token["id"]);
        assert_eq!(token["type"], "public-key");
        assert_eq!(token["response"]["signature"], "CAkK");
        assert_eq!(token["extensions"], json!({"appid": true}));
        assert!(token["response"]["userHandle"].is_null());
        assert_eq!(
            decode(token["response"]["clientDataJson"].as_str().unwrap())
                .unwrap(),
            authentication.client_data
        );
        let auth_data =
            decode(token["response"]["authenticatorData"].as_str().unwrap())
                .unwrap();
        assert_eq!(auth_data.len(), 37);
        assert_eq!(&auth_data[32..], &[1, 0, 0, 0, 1]);
    }

    #[test]
    fn rejects_unknown_or_ambiguous_credentials() {
        let mut authentication =
            prepare("https://vault.example.com", challenge()).unwrap();
        let mut unknown = result();
        unknown.assertion.credentials = Some(PublicKeyCredentialDescriptor {
            id: vec![99],
            transports: vec![],
        });
        assert!(assertion_token(unknown, &authentication).is_err());
        authentication
            .args
            .allow_list
            .push(PublicKeyCredentialDescriptor {
                id: vec![99],
                transports: vec![],
            });
        assert!(assertion_token(result(), &authentication).is_err());
    }

    #[test]
    fn prepare_bitwarden_cloud() {
        let request = json!({
            "challenge": "AQIDBA", "rpId": "vault.bitwarden.com",
            "allowCredentials": [{"type": "public-key", "id": "BQYH"}],
            "userVerification": "discouraged",
            "extensions": {"appid": "https://vault.bitwarden.com/app-id.json"},
        });
        let authentication =
            prepare("https://vault.bitwarden.com", request).unwrap();
        assert_eq!(authentication.args.origin, "https://vault.bitwarden.com");
        assert!(!authentication.args.use_ctap1_fallback);
    }

    #[test]
    fn prepare_rejects_rp_mismatch_naming_hosts() {
        let mut request = challenge();
        request["rpId"] = "evil.example".into();
        let Err(err) = prepare("https://vault.bitwarden.com", request) else {
            panic!("expected error");
        };
        let text = err.to_string();
        assert!(text.contains("evil.example"), "{text}");
        assert!(text.contains("vault.bitwarden.com"), "{text}");
        assert!(text.contains("rbw config set ui_url"), "{text}");
    }
}

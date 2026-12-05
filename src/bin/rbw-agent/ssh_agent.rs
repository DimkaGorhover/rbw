// ssh-key 0.6 signs ed25519 through signature 2; rsa 0.10 brings its own signature 3
use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
use signature::Signer as _;

const SSH_AGENT_RSA_SHA2_256: u32 = 2;
const SSH_AGENT_RSA_SHA2_512: u32 = 4;

#[derive(Clone)]
pub struct SshAgent {
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
}

impl SshAgent {
    pub fn new(
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        Self { state }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let socket = rbw::dirs::ssh_agent_socket_file();

        let _ = std::fs::remove_file(&socket); // Ignore error if it doesn't exist

        let listener = tokio::net::UnixListener::bind(socket)?;
        ssh_agent_lib::agent::listen(RetryListener(listener), self).await?;

        Ok(())
    }
}

// the library's own UnixListener impl makes `listen` return on the first
// accept error (e.g. EMFILE), which would end the ssh-agent for good
#[derive(Debug)]
struct RetryListener(tokio::net::UnixListener);

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::ListeningSocket for RetryListener {
    type Stream = tokio::net::UnixStream;

    async fn accept(&mut self) -> std::io::Result<Self::Stream> {
        loop {
            match self.0.accept().await {
                Ok((s, _)) => return Ok(s),
                Err(e) => {
                    log::warn!("failed to accept ssh-agent connection: {e}");
                    // without a pause, EMFILE would spin this loop
                    tokio::time::sleep(std::time::Duration::from_millis(100))
                        .await;
                }
            }
        }
    }
}

impl ssh_agent_lib::agent::Agent<RetryListener> for SshAgent {
    fn new_session(
        &mut self,
        _socket: &tokio::net::UnixStream,
    ) -> impl ssh_agent_lib::agent::Session {
        self.clone()
    }
}

// one unparseable key must not hide the others
fn identities(keys: Vec<String>) -> Vec<ssh_agent_lib::proto::Identity> {
    keys.into_iter()
        .filter_map(|p| {
            match p.parse::<ssh_agent_lib::ssh_key::PublicKey>() {
                Ok(pk) => Some(ssh_agent_lib::proto::Identity {
                    credential: ssh_agent_lib::proto::PublicCredential::Key(
                        pk.key_data().clone(),
                    ),
                    comment: String::new(),
                }),
                Err(e) => {
                    log::warn!(
                        "skipping ssh key that failed to parse: {e:#}"
                    );
                    None
                }
            }
        })
        .collect()
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for SshAgent {
    async fn request_identities(
        &mut self,
    ) -> Result<
        Vec<ssh_agent_lib::proto::Identity>,
        ssh_agent_lib::error::AgentError,
    > {
        let keys = crate::actions::get_ssh_public_keys(self.state.clone())
            .await
            .map_err(|e| ssh_agent_lib::error::AgentError::Other(e.into()))?;
        Ok(identities(keys))
    }

    async fn sign(
        &mut self,
        request: ssh_agent_lib::proto::SignRequest,
    ) -> Result<
        ssh_agent_lib::ssh_key::Signature,
        ssh_agent_lib::error::AgentError,
    > {
        let pubkey = ssh_agent_lib::ssh_key::PublicKey::new(
            request.credential.key_data().clone(),
            "",
        );

        let private_key =
            crate::actions::find_ssh_private_key(self.state.clone(), pubkey)
                .await
                .map_err(|e| {
                    ssh_agent_lib::error::AgentError::Other(e.into())
                })?;

        match private_key.key_data() {
            ssh_agent_lib::ssh_key::private::KeypairData::Ed25519(key) => key
                .try_sign(&request.data)
                .map_err(ssh_agent_lib::error::AgentError::other),

            ssh_agent_lib::ssh_key::private::KeypairData::Rsa(key) => {
                sign_rsa(key, request.flags, &request.data)
            }

            // TODO: Check which other key types are supported by bitwarden
            other => Err(ssh_agent_lib::error::AgentError::Other(
                format!("Unsupported key type: {other:?}").into(),
            )),
        }
    }
}

fn sign_rsa(
    key: &ssh_agent_lib::ssh_key::private::RsaKeypair,
    flags: u32,
    data: &[u8],
) -> Result<ssh_agent_lib::ssh_key::Signature, ssh_agent_lib::error::AgentError>
{
    let p = key.private.p.as_bytes();
    let q = key.private.q.as_bytes();
    // p and q are secret: decode at a fixed precision, not vartime
    let bits = u32::try_from(p.len().max(q.len()) * 8)
        .map_err(ssh_agent_lib::error::AgentError::other)?;
    let p = rsa::BoxedUint::from_be_slice(p, bits)
        .map_err(ssh_agent_lib::error::AgentError::other)?;
    let q = rsa::BoxedUint::from_be_slice(q, bits)
        .map_err(ssh_agent_lib::error::AgentError::other)?;
    let e = rsa::BoxedUint::from_be_slice_vartime(key.public.e.as_bytes());
    let rsa_key = rsa::PrivateKey::from_p_q(p, q, e)
        .map_err(ssh_agent_lib::error::AgentError::other)?;

    let mut rng = rand::rngs::SysRng;

    let (algorithm, sig_bytes) = if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
        let signing_key =
            rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(rsa_key);
        let signature = signing_key
            .try_sign_with_rng(&mut rng, data)
            .map_err(ssh_agent_lib::error::AgentError::other)?;

        ("rsa-sha2-512", signature.to_bytes())
    } else if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
        let signing_key =
            rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa_key);
        let signature = signing_key
            .try_sign_with_rng(&mut rng, data)
            .map_err(ssh_agent_lib::error::AgentError::other)?;

        ("rsa-sha2-256", signature.to_bytes())
    } else {
        let signing_key =
            rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new_unprefixed(rsa_key);
        let signature = signing_key
            .try_sign_with_rng(&mut rng, data)
            .map_err(ssh_agent_lib::error::AgentError::other)?;

        ("ssh-rsa", signature.to_bytes())
    };

    ssh_agent_lib::ssh_key::Signature::new(
        ssh_agent_lib::ssh_key::Algorithm::new(algorithm)
            .map_err(ssh_agent_lib::error::AgentError::other)?,
        sig_bytes,
    )
    .map_err(ssh_agent_lib::error::AgentError::other)
}

// expected values: python cryptography, see src/testdata/README.md
#[cfg(test)]
mod test {
    #[test]
    fn test_identities_skips_bad_key() {
        let keys = vec![
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICrw9+Z4xAg0h4/Ewvde0IbOCldQJJQG6HKJPiPUkmBf".to_string(),
            "garbage".to_string(),
        ];
        assert_eq!(super::identities(keys).len(), 1);
    }

    fn sign(flags: u32) -> (String, String) {
        let key = ssh_agent_lib::ssh_key::PrivateKey::from_openssh(
            include_str!("../../testdata/rsa2048.openssh"),
        )
        .unwrap();
        let ssh_agent_lib::ssh_key::private::KeypairData::Rsa(key) =
            key.key_data()
        else {
            panic!("not an rsa key");
        };
        let sig = super::sign_rsa(key, flags, b"ssh sign me").unwrap();
        let hex = sig.as_bytes().iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
        (sig.algorithm().to_string(), hex)
    }

    #[test]
    fn test_sign_rsa_sha2_512() {
        assert_eq!(
            sign(super::SSH_AGENT_RSA_SHA2_512),
            ("rsa-sha2-512".to_string(), "04d7ccf6b9b507d2505ae0811d418adc36509840c89941d925f38a50a108c8c0f6ee53f2380f76aa8e1bd15b60b863f9888bd428d98362e8b2f5bfb94b4ebd30fa083e429882a4c151c2859ea6b81bd77f69e05a22191d5bd05a7d5f71a97c4b53ac2457db69a3ef9157fab16921e8bfcfb472bc804bdec3a3c57376c385ebf99d140f32d1a63522f486f0a8652134675d61810f23a29a3725b46a79fd9e79916a108ce5bda98e690ad6f2eb0572f324537064956bb287e1b2f84e1ba8a10aaa6f81519656a7b9859d1ea291e3ad2b9771bf960c4e5bbd4ee8adccfc91687e15d747c544595c9c2238453550e6a18209bc7fb405ee196700900d7cd8d32d9aea".to_string())
        );
    }

    #[test]
    fn test_sign_rsa_sha2_256() {
        assert_eq!(
            sign(super::SSH_AGENT_RSA_SHA2_256),
            ("rsa-sha2-256".to_string(), "4cd766f26b6101b0ff3e5b3d3c852c352fa7ab1879295cddc72e8ea2bee278cb5a5cc682d6e7afaa86612e925a535ff59e6dc291a9cd8ccb9301c40f3892e57ac81ac1f5fb89e8a7999ee5cc78030db7ba39220bb2ae0e25c9b8c95a7d03f6112e1a1f189157ff5ce8f22f771ae5b0a030107f3cc41d910b07e343f95efcc6eb171f86c4f30b1cb3d4132bf5c355c7c44d152b62003abf8d73c71fe7f4fc55d37fb629f26aceee45c91921049d9726b312e07a5b736cf13e8f39ac96066b1fd0c548ff82b87cacf3fec03d27d1876aa9f89b36a771806dbc44e27c019d5c71953aa9a6b7ee25738585f88895a26f646a5bf5aac0487859432935801be5751914".to_string())
        );
    }
}

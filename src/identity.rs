use crate::prelude::*;

use sha1::Digest as _;

pub struct Identity {
    pub email: String,
    pub keys: crate::locked::Keys,
    pub master_password_hash: crate::locked::PasswordHash,
}

impl Identity {
    pub fn new(
        email: &str,
        password: &crate::locked::Password,
        kdf: crate::api::KdfType,
        iterations: u32,
        memory: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Self> {
        let email = email.trim().to_lowercase();

        // the server picks these, so a bad server could ask for a hash that
        // is cheap to brute force. the floors are the lowest any server lets
        // an account use (bitwarden and vaultwarden argon2 memory 15 MiB,
        // vaultwarden argon2 iterations 1); memory is also capped, so the
        // server can't make the agent allocate gigabytes. the iteration
        // ceilings are bitwarden's server maxima, so a bad server can't make
        // unlock hang for hours; vaultwarden only enforces minimums, so a
        // vaultwarden account set above them through the API is refused
        match kdf {
            crate::api::KdfType::Pbkdf2 => {
                check_kdf(
                    "kdf iterations",
                    Some(iterations),
                    5_000..=2_000_000,
                )?;
            }
            crate::api::KdfType::Argon2id => {
                check_kdf("kdf iterations", Some(iterations), 1..=10)?;
                check_kdf("kdf memory (MiB)", memory, 15..=1024)?;
                check_kdf("kdf parallelism", parallelism, 1..=16)?;
            }
        }

        let mut keys = crate::locked::Vec::new();
        keys.extend(std::iter::repeat_n(0, 64));

        let enc_key = &mut keys.data_mut()[0..32];

        match kdf {
            crate::api::KdfType::Pbkdf2 => {
                pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
                    password.password(),
                    email.as_bytes(),
                    iterations,
                    enc_key,
                )
                .map_err(|_| Error::Pbkdf2)?;
            }

            crate::api::KdfType::Argon2id => {
                let mut hasher = sha2::Sha256::new();
                hasher.update(email.as_bytes());
                let salt = hasher.finalize();

                // checked above: both are set and small enough
                let params = argon2::Params::new(
                    memory.unwrap_or_default() * 1024,
                    iterations,
                    parallelism.unwrap_or_default(),
                    Some(32),
                )
                .map_err(|_| Error::Argon2)?;
                // our own memory so it is wiped on drop, error paths included
                let mut blocks = zeroize::Zeroizing::new(vec![
                    argon2::Block::default();
                    params.block_count()
                ]);
                argon2::Argon2::new(
                    argon2::Algorithm::Argon2id,
                    argon2::Version::V0x13,
                    params,
                )
                .hash_password_into_with_memory(
                    password.password(),
                    &salt,
                    enc_key,
                    &mut blocks[..],
                )
                .map_err(|_| Error::Argon2)?;
            }
        }

        let mut hash = crate::locked::Vec::new();
        hash.extend(std::iter::repeat_n(0, 32));
        pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
            enc_key,
            password.password(),
            1,
            hash.data_mut(),
        )
        .map_err(|_| Error::Pbkdf2)?;

        let hkdf = hkdf::Hkdf::<sha2::Sha256>::from_prk(enc_key)
            .map_err(|_| Error::HkdfExpand)?;
        hkdf.expand(b"enc", enc_key)
            .map_err(|_| Error::HkdfExpand)?;
        let mac_key = &mut keys.data_mut()[32..64];
        hkdf.expand(b"mac", mac_key)
            .map_err(|_| Error::HkdfExpand)?;

        let keys = crate::locked::Keys::new(keys)?;
        let master_password_hash = crate::locked::PasswordHash::new(hash);

        Ok(Self {
            email: email.clone(),
            keys,
            master_password_hash,
        })
    }
}

fn check_kdf(
    name: &'static str,
    value: Option<u32>,
    range: impl std::ops::RangeBounds<u32> + std::fmt::Debug,
) -> Result<()> {
    match value {
        Some(v) if range.contains(&v) => Ok(()),
        _ => Err(Error::KdfOutOfRange {
            name,
            value: value
                .map_or_else(|| "nothing".to_string(), |v| v.to_string()),
            range: format!("{range:?}"),
        }),
    }
}

// expected values: python hashlib/cryptography/argon2-cffi, see src/testdata/README.md
#[cfg(test)]
mod test {
    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    fn derive(
        kdf: crate::api::KdfType,
        iterations: u32,
        memory: Option<u32>,
        parallelism: Option<u32>,
    ) -> (String, String) {
        let mut password = crate::locked::Vec::new();
        password.extend(b"correct horse battery staple".iter().copied());
        let password = crate::locked::Password::new(password);
        let identity = super::Identity::new(
            "Test@Example.com ",
            &password,
            kdf,
            iterations,
            memory,
            parallelism,
        )
        .unwrap();
        let mut keys = identity.keys.enc_key().to_vec();
        keys.extend_from_slice(identity.keys.mac_key());
        (hex(&keys), hex(identity.master_password_hash.hash()))
    }

    #[test]
    fn test_kdf_out_of_range_is_rejected() {
        let password =
            crate::locked::Password::new(crate::locked::Vec::new());
        let new = |kdf, iterations, memory, parallelism| {
            super::Identity::new(
                "a@b.c",
                &password,
                kdf,
                iterations,
                memory,
                parallelism,
            )
            .is_err()
        };
        assert!(new(crate::api::KdfType::Pbkdf2, 1, None, None));
        assert!(new(crate::api::KdfType::Argon2id, 3, None, Some(1)));
        assert!(new(crate::api::KdfType::Argon2id, 3, Some(1), Some(1)));
        assert!(new(
            crate::api::KdfType::Argon2id,
            3,
            Some(u32::MAX),
            Some(1)
        ));
        assert!(new(crate::api::KdfType::Argon2id, 0, Some(16), Some(1)));
        assert!(new(crate::api::KdfType::Argon2id, 1, Some(16), Some(0)));
        assert!(new(crate::api::KdfType::Pbkdf2, 2_000_001, None, None));
        assert!(new(crate::api::KdfType::Argon2id, 11, Some(15), Some(1)));
        // the bounds themselves are fine (checked without hashing)
        assert!(
            super::check_kdf("i", Some(2_000_000), 5_000..=2_000_000).is_ok()
        );
        assert!(super::check_kdf("i", Some(10), 1..=10).is_ok());
        // the lowest settings a server accepts must still work
        assert!(!new(crate::api::KdfType::Argon2id, 1, Some(15), Some(1)));
        assert!(!new(crate::api::KdfType::Pbkdf2, 5_000, None, None));
    }

    #[test]
    fn test_pbkdf2_known_answer() {
        let (keys, hash) =
            derive(crate::api::KdfType::Pbkdf2, 5000, None, None);
        assert_eq!(keys, "51b580d993b9a66c85507da24f5f859b454a4b041d5f09026bd1505924f806236003abcbec7d9f1a5d22d286be567594936eee96ee66afea96f74a8040ec4b05"); // gitleaks:allow (test-derived)
        assert_eq!(hash, "5f0ce1dfee292b02a2b53c693b8b79801ab2f25efea482771192c0fca1acecfb");
    }

    #[test]
    fn test_argon2id_known_answer() {
        let (keys, hash) =
            derive(crate::api::KdfType::Argon2id, 3, Some(16), Some(1));
        assert_eq!(keys, "48b26e162372f072eca4894ccf258b25465d98ecefacbcccbb5d44a9d92a540b7e8a3ff7dd532ef776b3cc9cbc81cd0ec3d0192daa59799458cdfd42dd0a9daf"); // gitleaks:allow (test-derived)
        assert_eq!(hash, "b1ed81fa290981b1c8f9d922c68afe7140b82f621769962334a7a0f6e2b0b6d2");
    }
}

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

        let iterations = std::num::NonZeroU32::new(iterations)
            .ok_or(Error::Pbkdf2ZeroIterations)?;

        let mut keys = crate::locked::Vec::new();
        keys.extend(std::iter::repeat_n(0, 64));

        let enc_key = &mut keys.data_mut()[0..32];

        match kdf {
            crate::api::KdfType::Pbkdf2 => {
                pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
                    password.password(),
                    email.as_bytes(),
                    iterations.get(),
                    enc_key,
                )
                .map_err(|_| Error::Pbkdf2)?;
            }

            crate::api::KdfType::Argon2id => {
                let mut hasher = sha2::Sha256::new();
                hasher.update(email.as_bytes());
                let salt = hasher.finalize();

                let argon2_config = argon2::Argon2::new(
                    argon2::Algorithm::Argon2id,
                    argon2::Version::V0x13,
                    argon2::Params::new(
                        memory.unwrap() * 1024,
                        iterations.get(),
                        parallelism.unwrap(),
                        Some(32),
                    )
                    .unwrap(),
                );
                argon2::Argon2::hash_password_into(
                    &argon2_config,
                    password.password(),
                    &salt,
                    enc_key,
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

        let keys = crate::locked::Keys::new(keys);
        let master_password_hash = crate::locked::PasswordHash::new(hash);

        Ok(Self {
            email: email.clone(),
            keys,
            master_password_hash,
        })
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
    fn test_pbkdf2_known_answer() {
        let (keys, hash) =
            derive(crate::api::KdfType::Pbkdf2, 5000, None, None);
        assert_eq!(keys, "51b580d993b9a66c85507da24f5f859b454a4b041d5f09026bd1505924f806236003abcbec7d9f1a5d22d286be567594936eee96ee66afea96f74a8040ec4b05"); // gitleaks:allow (test-derived)
        assert_eq!(hash, "5f0ce1dfee292b02a2b53c693b8b79801ab2f25efea482771192c0fca1acecfb");
    }

    #[test]
    fn test_argon2id_known_answer() {
        let (keys, hash) =
            derive(crate::api::KdfType::Argon2id, 3, Some(1), Some(1));
        assert_eq!(keys, "6062a308643abc4da997875001d308fa544a955ae5cda6079b35bd7cabca95848d8809e4a372d9c8cb04d2adf24b8efa14a22c015146ae15e83ae004e9be24c5"); // gitleaks:allow (test-derived)
        assert_eq!(hash, "49763db09e5ac8210b849f021dfd2d6ef46a0901c8764dd5d679d08125d8c390");
    }
}

use crate::prelude::*;

use aes::cipher::{
    BlockModeDecrypt as _, BlockModeEncrypt as _, KeyIvInit as _,
};
use hmac::{KeyInit as _, Mac as _};
use pkcs8::DecodePrivateKey as _;
use rand::Rng as _;
use zeroize::Zeroize as _;

pub enum CipherString {
    Symmetric {
        // ty: 2 (AES_256_CBC_HMAC_SHA256)
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
        mac: Vec<u8>,
    },
    Asymmetric {
        // ty: 4 (RSA_2048_OAEP_SHA1)
        ciphertext: Vec<u8>,
    },
}

impl CipherString {
    pub fn new(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 2 {
            return Err(Error::InvalidCipherString {
                reason: "couldn't find type".to_string(),
            });
        }

        let ty = parts[0].as_bytes();
        if ty.len() != 1 {
            return Err(Error::UnimplementedCipherStringType {
                ty: parts[0].to_string(),
            });
        }

        let ty = ty[0].wrapping_sub(b'0');
        let contents = parts[1];

        match ty {
            2 => {
                // the mac is required: without it nothing proves the data is
                // unchanged, and a stripped copy would dodge the agent's
                // master password reprompt check, which hashes the string
                let parts: Vec<&str> = contents.split('|').collect();
                if parts.len() != 3 {
                    return Err(Error::InvalidCipherString {
                        reason: format!(
                            "type 2 cipherstring with {} parts",
                            parts.len()
                        ),
                    });
                }

                let iv = crate::base64::decode(parts[0])
                    .map_err(|source| Error::InvalidBase64 { source })?;
                let ciphertext = crate::base64::decode(parts[1])
                    .map_err(|source| Error::InvalidBase64 { source })?;
                let mac = crate::base64::decode(parts[2])
                    .map_err(|source| Error::InvalidBase64 { source })?;

                Ok(Self::Symmetric {
                    iv,
                    ciphertext,
                    mac,
                })
            }
            4 | 6 => {
                // the only difference between 4 and 6 is the HMAC256
                // signature appended at the end
                // https://github.com/bitwarden/jslib/blob/785b681f61f81690de6df55159ab07ae710bcfad/src/enums/encryptionType.ts#L8
                // format is: <cipher_text_b64>|<hmac_sig>
                let contents = contents.split('|').next().unwrap();
                let ciphertext = crate::base64::decode(contents)
                    .map_err(|source| Error::InvalidBase64 { source })?;
                Ok(Self::Asymmetric { ciphertext })
            }
            _ => {
                if ty < 6 {
                    Err(Error::TooOldCipherStringType { ty: ty.to_string() })
                } else {
                    Err(Error::UnimplementedCipherStringType {
                        ty: ty.to_string(),
                    })
                }
            }
        }
    }

    pub fn encrypt_symmetric(
        keys: &crate::locked::Keys,
        plaintext: &[u8],
    ) -> Result<Self> {
        let iv = random_iv();

        let cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(
            keys.enc_key(),
            &iv,
        )
        .map_err(|source| Error::CreateBlockMode { source })?;
        let ciphertext =
            cipher.encrypt_padded_vec::<block_padding::Pkcs7>(plaintext);

        let mut digest =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(keys.mac_key())
                .map_err(|source| Error::CreateHmac { source })?;
        digest.update(&iv);
        digest.update(&ciphertext);
        let mac = digest.finalize().into_bytes().as_slice().to_vec();

        Ok(Self::Symmetric {
            iv,
            ciphertext,
            mac,
        })
    }

    pub fn decrypt_symmetric(
        &self,
        keys: &crate::locked::Keys,
        entry_key: Option<&crate::locked::Keys>,
    ) -> Result<Vec<u8>> {
        if let Self::Symmetric {
            iv,
            ciphertext,
            mac,
        } = self
        {
            let cipher = decrypt_common_symmetric(
                entry_key.unwrap_or(keys),
                iv,
                ciphertext,
                mac,
            )?;
            cipher
                .decrypt_padded_vec::<block_padding::Pkcs7>(ciphertext)
                .map_err(|source| Error::Decrypt { source })
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found an asymmetric cipherstring, expecting symmetric"
                        .to_string(),
            })
        }
    }

    pub fn decrypt_locked_symmetric(
        &self,
        keys: &crate::locked::Keys,
    ) -> Result<crate::locked::Vec> {
        if let Self::Symmetric {
            iv,
            ciphertext,
            mac,
        } = self
        {
            let cipher = decrypt_common_symmetric(keys, iv, ciphertext, mac)?;
            if ciphertext.len() > crate::locked::LEN {
                return Err(Error::InvalidCipherString {
                    reason: "ciphertext too large".to_string(),
                });
            }
            let mut res = crate::locked::Vec::new();
            res.extend(ciphertext.iter().copied());
            cipher
                .decrypt_padded::<block_padding::Pkcs7>(res.data_mut())
                .map_err(|source| Error::Decrypt { source })?;
            Ok(res)
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found an asymmetric cipherstring, expecting symmetric"
                        .to_string(),
            })
        }
    }

    pub fn decrypt_locked_asymmetric(
        &self,
        private_key: &crate::locked::PrivateKey,
    ) -> Result<crate::locked::Vec> {
        if let Self::Asymmetric { ciphertext } = self {
            let privkey_data = private_key.private_key();
            let privkey_data =
                pkcs7_unpad(privkey_data).ok_or(Error::Padding)?;
            let pkey = rsa::PrivateKey::from_pkcs8_der(privkey_data)
                .map_err(|source| Error::RsaPkcs8 { source })?;
            let mut bytes = pkey
                .decrypt(rsa::Oaep::<sha1::Sha1>::new(), ciphertext)
                .map_err(|source| Error::Rsa { source })?;

            // XXX it'd be great if the rsa crate would let us decrypt
            // into a preallocated buffer directly to avoid the
            // intermediate vec that needs to be manually zeroized, etc
            let mut res = crate::locked::Vec::new();
            res.extend(bytes.iter().copied());
            bytes.zeroize();

            Ok(res)
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found a symmetric cipherstring, expecting asymmetric"
                        .to_string(),
            })
        }
    }
}

fn decrypt_common_symmetric(
    keys: &crate::locked::Keys,
    iv: &[u8],
    ciphertext: &[u8],
    mac: &[u8],
) -> Result<cbc::Decryptor<aes::Aes256>> {
    let mut key = hmac::Hmac::<sha2::Sha256>::new_from_slice(keys.mac_key())
        .map_err(|source| Error::CreateHmac { source })?;
    key.update(iv);
    key.update(ciphertext);
    if key.verify_slice(mac).is_err() {
        return Err(Error::InvalidMac);
    }

    cbc::Decryptor::<aes::Aes256>::new_from_slices(keys.enc_key(), iv)
        .map_err(|source| Error::CreateBlockMode { source })
}

impl std::fmt::Display for CipherString {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Symmetric {
                iv,
                ciphertext,
                mac,
            } => {
                let iv = crate::base64::encode(iv);
                let ciphertext = crate::base64::encode(ciphertext);
                let mac = crate::base64::encode(mac);
                write!(f, "2.{iv}|{ciphertext}|{mac}")
            }
            Self::Asymmetric { ciphertext } => {
                let ciphertext = crate::base64::encode(ciphertext);
                write!(f, "4.{ciphertext}")
            }
        }
    }
}

fn random_iv() -> Vec<u8> {
    let mut iv = vec![0_u8; 16];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut iv);
    iv
}

// XXX this should ideally just be block_padding::Pkcs7::unpad, but i can't
// figure out how to get the generic types to work out
fn pkcs7_unpad(b: &[u8]) -> Option<&[u8]> {
    if b.is_empty() {
        return None;
    }

    let padding_val = b[b.len() - 1];
    if padding_val == 0 {
        return None;
    }

    let padding_len = usize::from(padding_val);
    if padding_len > b.len() {
        return None;
    }

    for c in b.iter().copied().skip(b.len() - padding_len) {
        if c != padding_val {
            return None;
        }
    }

    Some(&b[..b.len() - padding_len])
}

#[test]
fn test_pkcs7_unpad() {
    let tests = [
        (&[][..], None),
        (&[0x01][..], Some(&[][..])),
        (&[0x02, 0x02][..], Some(&[][..])),
        (&[0x03, 0x03, 0x03][..], Some(&[][..])),
        (&[0x69, 0x01][..], Some(&[0x69][..])),
        (&[0x69, 0x02, 0x02][..], Some(&[0x69][..])),
        (&[0x69, 0x03, 0x03, 0x03][..], Some(&[0x69][..])),
        (&[0x02][..], None),
        (&[0x03][..], None),
        (&[0x69, 0x69, 0x03, 0x03][..], None),
        (&[0x00][..], None),
        (&[0x02, 0x00][..], None),
    ];
    for (input, expected) in tests {
        let got = pkcs7_unpad(input);
        assert_eq!(got, expected);
    }
}

#[test]
fn test_cipherstring_type_below_zero_is_error() {
    assert!(CipherString::new("!.abc").is_err());
}

// expected values: python cryptography, see src/testdata/README.md
#[cfg(test)]
mod known_answer {
    use super::CipherString;

    const PLAINTEXT: &[u8] = b"hello rbw, this is a vault secret";
    const SYMMETRIC: &str = "2.ZGVmZ2hpamtsbW5vcHFycw==|3whrhanoJOIIoXdJPBt7biV82GFLDGh2Ui3Asa8T6CFFxNVQZvQ0NofsHW6aR1H/|/EVP3CgBHgfPI283FGqJT19fiOb1OAZrBqB7YeSY0/Q=";
    const ASYMMETRIC: &str = "4.Ymnukzt3kqdsYsfpStappXs2hk8q1IihLfKvKmw7XJvcYqqP4ZePZ8jVO4AbX00ZVo2M0q5reONIab+EyIYA0DuougesJpbqCKGzzUOREGiKQAmvb7xTPfor/MT0ci6M/YFAJt3AE1vaGpv6wohhyCYe63qWCnwmVFxRyRCq8yVNw0XGH6OuyL43B/bK/WoVx/wUsmNb1wvQXpVCslEQ5oSjug8qutZb2N1s2oYqz1Khq/yTDTH2p4xkhOSv4ILng9+/4Mj3ghX6d4/6R5D0b1fJlsN4Cr+X5iQCNJtzNjaTGME04KxiQbQkY8feNMgbcg1Ev1gRd/7osvejIzUEUA==";

    fn keys() -> crate::locked::Keys {
        let mut keys = crate::locked::Vec::new();
        keys.extend(0..64);
        crate::locked::Keys::new(keys).unwrap()
    }

    #[test]
    fn test_decrypt_symmetric() {
        let cs = CipherString::new(SYMMETRIC).unwrap();
        assert_eq!(cs.decrypt_symmetric(&keys(), None).unwrap(), PLAINTEXT);
        // the locked variant decrypts in place and leaves the padding
        let locked = cs.decrypt_locked_symmetric(&keys()).unwrap();
        assert_eq!(super::pkcs7_unpad(locked.data()), Some(PLAINTEXT));
    }

    #[test]
    fn test_decrypt_symmetric_rejects_bad_mac() {
        let mut cs = CipherString::new(SYMMETRIC).unwrap();
        if let CipherString::Symmetric { mac, .. } = &mut cs {
            mac[0] ^= 1;
        }
        assert!(matches!(
            cs.decrypt_symmetric(&keys(), None),
            Err(crate::error::Error::InvalidMac)
        ));
    }

    #[test]
    fn test_symmetric_without_mac_is_rejected() {
        let stripped = SYMMETRIC.rsplit_once('|').unwrap().0;
        assert!(CipherString::new(stripped).is_err());
    }

    #[test]
    fn test_encrypt_symmetric_round_trip() {
        let cs = CipherString::encrypt_symmetric(&keys(), PLAINTEXT).unwrap();
        let cs = CipherString::new(&cs.to_string()).unwrap();
        assert_eq!(cs.decrypt_symmetric(&keys(), None).unwrap(), PLAINTEXT);
    }

    #[test]
    fn test_oversized_ciphertext_is_error() {
        let cs =
            CipherString::encrypt_symmetric(&keys(), &[0; 5000]).unwrap();
        assert!(cs.decrypt_locked_symmetric(&keys()).is_err());
    }

    #[test]
    fn test_decrypt_asymmetric() {
        // the vault stores the pkcs8 key pkcs7-padded, as it came out of aes-cbc
        let mut der = crate::base64::decode(
            include_str!("testdata/rsa2048.pk8.b64").trim(),
        )
        .unwrap();
        let pad = 16 - der.len() % 16;
        der.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad));
        let mut key = crate::locked::Vec::new();
        key.extend(der.into_iter());
        let key = crate::locked::PrivateKey::new(key);

        let cs = CipherString::new(ASYMMETRIC).unwrap();
        let plain = cs.decrypt_locked_asymmetric(&key).unwrap();
        assert_eq!(plain.data(), (0..64).collect::<Vec<u8>>());
    }
}

// The default number of seconds the generated TOTP
// code lasts for before a new one must be generated
const TOTP_DEFAULT_STEP: u64 = 30;

struct TotpParams {
    secret: Vec<u8>,
    algorithm: totp_rs::Algorithm,
    digits: usize,
    period: u64,
}

fn decode_totp_secret(secret: &str) -> anyhow::Result<Vec<u8>> {
    let secret = secret.trim().replace(' ', "").to_ascii_uppercase();
    let alphabets = [
        base32::Alphabet::Rfc4648 { padding: false },
        base32::Alphabet::Rfc4648 { padding: true },
    ];
    for alphabet in alphabets {
        if let Some(secret) = base32::decode(alphabet, &secret) {
            // an empty key would still yield a valid-looking code
            if secret.is_empty() {
                return Err(anyhow::anyhow!("totp secret is empty"));
            }
            return Ok(secret);
        }
    }
    Err(anyhow::anyhow!("totp secret was not valid base32"))
}

fn parse_totp_secret(secret: &str) -> anyhow::Result<TotpParams> {
    if let Ok(u) = url::Url::parse(secret) {
        match u.scheme() {
            "otpauth" => {
                if u.host_str() != Some("totp") {
                    return Err(anyhow::anyhow!(
                        "totp secret url must have totp host"
                    ));
                }

                let query: std::collections::HashMap<_, _> =
                    u.query_pairs().collect();

                let secret = decode_totp_secret(
                    query.get("secret").ok_or_else(|| {
                        anyhow::anyhow!("totp secret url must have secret")
                    })?,
                )?;
                let algorithm = match query.get("algorithm") {
                    None => totp_rs::Algorithm::SHA1,
                    Some(a) => match a.to_ascii_uppercase().as_str() {
                        "SHA1" => totp_rs::Algorithm::SHA1,
                        "SHA256" => totp_rs::Algorithm::SHA256,
                        "SHA512" => totp_rs::Algorithm::SHA512,
                        "STEAM" => totp_rs::Algorithm::Steam,
                        alg => {
                            return Err(anyhow::anyhow!(
                                "{alg} is not a valid totp algorithm"
                            ))
                        }
                    },
                };
                let digits = match query.get("digits") {
                    Some(dig) => dig
                        .parse::<usize>()
                        .map_err(|_| anyhow::anyhow!("digits parameter in totp url must be a valid integer."))?,
                    None => 6,
                };
                if !(1..=9).contains(&digits) {
                    return Err(anyhow::anyhow!(
                        "digits parameter in totp url must be between 1 and 9"
                    ));
                }
                let period = match query.get("period") {
                    Some(dig) => {
                        dig.parse::<u64>().map_err(|_| anyhow::anyhow!("period parameter in totp url must be a valid integer."))?
                    }
                    None => TOTP_DEFAULT_STEP,
                };
                // a zero period would divide by zero inside totp-rs
                let period = if period == 0 {
                    TOTP_DEFAULT_STEP
                } else {
                    period
                };

                Ok(TotpParams {
                    secret,
                    algorithm,
                    digits,
                    period,
                })
            }
            "steam" => {
                let steam_secret = u.host_str().ok_or_else(|| {
                    anyhow::anyhow!("steam totp url must have a secret")
                })?;

                Ok(TotpParams {
                    secret: decode_totp_secret(steam_secret)?,
                    algorithm: totp_rs::Algorithm::Steam,
                    digits: 5,
                    period: TOTP_DEFAULT_STEP,
                })
            }
            _ => Err(anyhow::anyhow!(
                "totp secret url must have 'otpauth' or 'steam' scheme"
            )),
        }
    } else {
        Ok(TotpParams {
            secret: decode_totp_secret(secret)?,
            algorithm: totp_rs::Algorithm::SHA1,
            digits: 6,
            period: TOTP_DEFAULT_STEP,
        })
    }
}

pub fn generate(secret: &str) -> anyhow::Result<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    Ok(generate_at(secret, now)?.0)
}

/// The code at `unix_secs` and how many seconds it stays valid.
pub fn generate_at(
    secret: &str,
    unix_secs: u64,
) -> anyhow::Result<(String, u64)> {
    let totp = build_totp(secret)?;
    let step = totp.step();
    Ok((
        totp.generate(unix_secs).to_string(),
        step - (unix_secs % step),
    ))
}

fn build_totp(secret: &str) -> anyhow::Result<totp_rs::Totp> {
    let totp_params = parse_totp_secret(secret)?;

    // noncompliant: vault secrets can be shorter than rfc 4226's 128 bits
    Ok(match totp_params.algorithm {
        totp_rs::Algorithm::Steam => totp_rs::Builder::new_steam()
            .with_secret(totp_params.secret)
            .build_noncompliant(),
        algorithm => totp_rs::Builder::new()
            .with_algorithm(algorithm)
            .with_digits(u8::try_from(totp_params.digits)?)
            .with_skew(1) // the library docs say this should be a 1
            .with_step_duration(totp_params.period)
            .with_secret(totp_params.secret)
            .build_noncompliant(),
    })
}

#[cfg(test)]
mod test {
    use super::*;

    // rfc 6238 appendix b, sha1, 8 digits
    #[test]
    fn test_build_totp_rfc6238() {
        let totp = build_totp(
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8",
        )
        .unwrap();
        for (time, code) in [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (2_000_000_000, "69279037"),
        ] {
            assert_eq!(totp.generate(time).to_string(), code);
        }
    }

    #[test]
    fn test_decode_totp_secret() {
        let decoded = decode_totp_secret("NBSW Y3DP EB3W 64TM MQQQ").unwrap();
        let want = b"hello world!".to_vec();
        assert!(decoded == want, "strips spaces");
    }

    #[test]
    fn test_empty_secret_is_refused() {
        assert!(decode_totp_secret("").is_err());
        assert!(decode_totp_secret("  ").is_err());
        assert!(generate_at("", 59).is_err());
        assert!(generate_at("otpauth://totp/x?secret=", 59).is_err());
    }

    #[test]
    fn test_parse_totp_edge_cases() {
        const S: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let url = |q: &str| format!("otpauth://totp/x?secret={S}{q}");
        assert_eq!(parse_totp_secret(&url("&period=0")).unwrap().period, 30);
        assert!(parse_totp_secret(&url("&digits=10")).is_err());
        assert!(parse_totp_secret(&url("&digits=0")).is_err());
        assert!(parse_totp_secret("steam:ABC").is_err()); // no panic
        assert!(build_totp(&url("&algorithm=sha256")).is_ok());
        assert!(build_totp(&url("&algorithm=sha512")).is_ok());
        assert_eq!(
            build_totp(&url("&algorithm=md5"))
                .err()
                .unwrap()
                .to_string(),
            "MD5 is not a valid totp algorithm"
        );
        assert_eq!(
            generate_at(&url("&algorithm=steam"), 59).unwrap().0.len(),
            5
        );
        assert!(decode_totp_secret("GezdGNBVGY3TQOJQ").is_ok());
        assert!(build_totp(&format!("steam://{S}")).is_ok());
        assert_eq!(parse_totp_secret(&url("")).unwrap().digits, 6);
    }

    #[test]
    fn test_rfc6238_sha1() {
        assert_eq!(
            generate_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap(),
            ("287082".to_string(), 1)
        );
    }

    #[test]
    fn test_otpauth_digits_and_period() {
        let (code, left) = generate_at(
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60",
            59,
        )
        .unwrap();
        assert_eq!(code.len(), 8);
        assert_eq!(left, 1);
        let (_, left) =
            generate_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 30).unwrap();
        assert_eq!(left, 30);
    }

    #[test]
    fn test_steam_is_five_chars() {
        let (code, _) =
            generate_at("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59)
                .unwrap();
        assert_eq!(code.len(), 5);
    }
}

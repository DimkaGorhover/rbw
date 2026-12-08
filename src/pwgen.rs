use rand::seq::{IndexedRandom as _, IteratorRandom as _, SliceRandom as _};
use zeroize::Zeroizing;

const SYMBOLS: &[u8] = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const NUMBERS: &[u8] = b"0123456789";
const LETTERS: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const NONCONFUSABLES: &[u8] = b"34678abcdefhjkmnpqrtuwxy";

#[derive(Debug, Eq, PartialEq, Copy, Clone)]
pub enum Type {
    AllChars,
    NoSymbols,
    Numbers,
    NonConfusables,
    Diceware,
}

/// For `Type::Diceware`, `len` is the number of words.
pub fn pwgen(
    ty: Type,
    len: usize,
) -> crate::error::Result<Zeroizing<String>> {
    if len == 0 {
        return Err(crate::error::Error::InvalidPasswordLength);
    }
    if matches!(ty, Type::AllChars | Type::NoSymbols) && LENGTH.contains(&len)
    {
        // guarantees one character of each enabled class
        return Ok(generate(&Options {
            length: len,
            symbols: ty == Type::AllChars,
            ..Options::default()
        }));
    }
    let mut rng = rand::rng();

    let alphabet = match ty {
        Type::AllChars => {
            let mut v = vec![];
            v.extend(SYMBOLS.iter().copied());
            v.extend(NUMBERS.iter().copied());
            v.extend(LETTERS.iter().copied());
            v
        }
        Type::NoSymbols => {
            let mut v = vec![];
            v.extend(NUMBERS.iter().copied());
            v.extend(LETTERS.iter().copied());
            v
        }
        Type::Numbers => {
            let mut v = vec![];
            v.extend(NUMBERS.iter().copied());
            v
        }
        Type::NonConfusables => {
            let mut v = vec![];
            v.extend(NONCONFUSABLES.iter().copied());
            v
        }
        Type::Diceware => {
            return Ok(Zeroizing::new(diceware(&mut rng, len)));
        }
    };

    // sized up front: a reallocation would leave password bytes behind
    let mut pass: Vec<u8> = Vec::with_capacity(len);
    pass.extend(
        std::iter::repeat_with(|| *alphabet.choose(&mut rng).unwrap())
            .take(len),
    );
    // unwrap is safe because the method of generating passwords guarantees
    // valid utf8
    Ok(Zeroizing::new(String::from_utf8(pass).unwrap()))
}

pub const LENGTH: std::ops::RangeInclusive<usize> = 5..=128;
pub const WORDS: std::ops::RangeInclusive<usize> = 3..=20;
/// Characters that look alike; dropped when `avoid_ambiguous` is set.
pub const AMBIGUOUS: &[u8] = b"IOl01|";

#[derive(
    serde::Serialize,
    serde::Deserialize,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Password,
    Passphrase,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq,
)]
#[serde(default)]
pub struct Options {
    pub mode: Mode,
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    pub words: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mode: Mode::Password,
            length: 16,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
            words: 5,
        }
    }
}

impl Options {
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.length = self.length.clamp(*LENGTH.start(), *LENGTH.end());
        self.words = self.words.clamp(*WORDS.start(), *WORDS.end());
        if !(self.upper || self.lower || self.digits || self.symbols) {
            self.upper = true;
            self.lower = true;
            self.digits = true;
            self.symbols = true;
        }
        self
    }
}

pub fn generate(opts: &Options) -> Zeroizing<String> {
    let opts = opts.normalized();
    let mut rng = rand::rng();
    if opts.mode == Mode::Passphrase {
        return Zeroizing::new(diceware(&mut rng, opts.words));
    }

    let classes: Vec<Vec<u8>> = [
        (opts.upper, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ".as_slice()),
        (opts.lower, b"abcdefghijklmnopqrstuvwxyz".as_slice()),
        (opts.digits, NUMBERS),
        (opts.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, set)| {
        set.iter()
            .copied()
            .filter(|b| !(opts.avoid_ambiguous && AMBIGUOUS.contains(b)))
            .collect()
    })
    .collect();
    let union: Vec<u8> = classes.concat();

    // unwraps are safe: every class and the union are non-empty
    // sized up front: a reallocation would leave password bytes behind
    let mut pass: Vec<u8> =
        Vec::with_capacity(opts.length.max(classes.len()));
    pass.extend(classes.iter().map(|c| *c.choose(&mut rng).unwrap()));
    while pass.len() < opts.length {
        pass.push(*union.choose(&mut rng).unwrap());
    }
    pass.shuffle(&mut rng);
    // the alphabets are ASCII, so this is valid utf8
    Zeroizing::new(String::from_utf8(pass).unwrap())
}

fn diceware(rng: &mut impl rand::Rng, len: usize) -> String {
    let mut words = vec![];
    for _ in 0..len {
        // unwrap is safe because choose only returns None for an empty slice
        words.push(*crate::wordlist::EFF_LONG.iter().choose(rng).unwrap());
    }
    words.join(" ")
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_pwgen() {
        let pw = pwgen(Type::AllChars, 50).unwrap();
        assert_eq!(pw.len(), 50);
        // technically this could fail, but the chances are incredibly low
        // (around 0.000009%)
        assert_duplicates(&pw);

        let pw = pwgen(Type::AllChars, 100).unwrap();
        assert_eq!(pw.len(), 100);
        assert_duplicates(&pw);

        let pw = pwgen(Type::NoSymbols, 100).unwrap();
        assert_eq!(pw.len(), 100);
        assert_duplicates(&pw);

        let pw = pwgen(Type::Numbers, 100).unwrap();
        assert_eq!(pw.len(), 100);
        assert_duplicates(&pw);

        let pw = pwgen(Type::NonConfusables, 100).unwrap();
        assert_eq!(pw.len(), 100);
        assert_duplicates(&pw);
    }

    #[test]
    fn test_pwgen_classes() {
        for _ in 0..200 {
            let pw = pwgen(Type::AllChars, 5).unwrap();
            assert!(pw.bytes().any(|b| b.is_ascii_uppercase()));
            assert!(pw.bytes().any(|b| b.is_ascii_lowercase()));
            assert!(pw.bytes().any(|b| b.is_ascii_digit()));
            assert!(pw.bytes().any(|b| SYMBOLS.contains(&b)));
            let pw = pwgen(Type::NoSymbols, 5).unwrap();
            assert!(pw.bytes().any(|b| b.is_ascii_uppercase()));
            assert!(pw.bytes().any(|b| b.is_ascii_lowercase()));
            assert!(pw.bytes().any(|b| b.is_ascii_digit()));
            assert!(!pw.bytes().any(|b| SYMBOLS.contains(&b)));
        }
        assert_eq!(pwgen(Type::AllChars, 4).unwrap().len(), 4);
        assert_eq!(pwgen(Type::AllChars, 129).unwrap().len(), 129);
    }

    #[test]
    fn pwgen_exact_length() {
        assert_eq!(pwgen(Type::AllChars, 128).unwrap().len(), 128);
        assert_eq!(pwgen(Type::Numbers, 1).unwrap().len(), 1);
        assert!(pwgen(Type::AllChars, 0).is_err());
        assert!(pwgen(Type::Diceware, 0).is_err());
    }

    fn only(
        upper: bool,
        lower: bool,
        digits: bool,
        symbols: bool,
    ) -> Options {
        Options {
            upper,
            lower,
            digits,
            symbols,
            ..Options::default()
        }
    }

    #[test]
    fn test_generate_length_and_classes() {
        for length in [5, 16, 128] {
            for _ in 0..50 {
                let pw = generate(&Options {
                    length,
                    ..Options::default()
                });
                assert_eq!(pw.len(), length);
                assert!(pw.bytes().any(|b| b.is_ascii_uppercase()));
                assert!(pw.bytes().any(|b| b.is_ascii_lowercase()));
                assert!(pw.bytes().any(|b| b.is_ascii_digit()));
                assert!(pw.bytes().any(|b| SYMBOLS.contains(&b)));
            }
        }
        let pw = generate(&only(false, false, true, false));
        assert!(pw.bytes().all(|b| NUMBERS.contains(&b)));
        let pw = generate(&Options {
            length: 128,
            ..only(true, false, false, true)
        });
        assert!(pw
            .bytes()
            .all(|b| !b.is_ascii_lowercase() && !b.is_ascii_digit()));
    }

    #[test]
    fn test_generate_avoid_ambiguous() {
        for _ in 0..200 {
            let pw = generate(&Options {
                length: 128,
                avoid_ambiguous: true,
                ..Options::default()
            });
            assert_eq!(pw.len(), 128);
            assert!(!pw.bytes().any(|b| AMBIGUOUS.contains(&b)));
        }
    }

    #[test]
    fn test_generate_passphrase() {
        let pw = generate(&Options {
            mode: Mode::Passphrase,
            words: 7,
            ..Options::default()
        });
        assert_eq!(pw.split(' ').count(), 7);
    }

    #[test]
    fn test_normalized_bounds() {
        let n = |o: Options| o.normalized();
        let d = Options::default;
        assert_eq!(n(Options { length: 2, ..d() }).length, 5);
        assert_eq!(
            n(Options {
                length: 5000,
                ..d()
            })
            .length,
            128
        );
        assert_eq!(n(Options { words: 0, ..d() }).words, 3);
        assert_eq!(n(Options { words: 99, ..d() }).words, 20);
        assert_eq!(n(only(false, false, false, false)), d());
        assert_eq!(n(d()), d());
    }

    #[test]
    fn test_options_serde() {
        let d = Options::default();
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(serde_json::from_str::<Options>(&json).unwrap(), d);
        assert_eq!(
            serde_json::from_str::<Options>(r#"{"length":20}"#).unwrap(),
            Options { length: 20, ..d }
        );
    }

    #[track_caller]
    fn assert_duplicates(s: &str) {
        let mut set = std::collections::HashSet::new();
        for c in s.chars() {
            set.insert(c);
        }
        assert!(set.len() < s.len());
    }
}

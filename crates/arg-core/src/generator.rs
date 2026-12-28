//! The password generator (DESIGN section 4.8): characters or words drawn from the OS generator
//! by rejection sampling, so every choice is uniform. Passphrases use the EFF long word list
//! (7,776 words, CC BY 3.0 US, Electronic Frontier Foundation; `data/README.md`).

use zeroize::Zeroizing;

use crate::Error;

const WORDS_RAW: &str = include_str!("../data/eff_large_wordlist.txt");
const WORD_COUNT: usize = 7_776;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
/// Left out when `avoid_ambiguous` is set.
const AMBIGUOUS: &str = "Il1O0o|";

/// What `generate(options)` produces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeneratorOptions {
    /// Random characters.
    Password {
        /// 8 to 128.
        length: usize,
        /// Use lowercase letters.
        lower: bool,
        /// Use uppercase letters.
        upper: bool,
        /// Use digits.
        digits: bool,
        /// Use symbols.
        symbols: bool,
        /// Leave out characters that are easily confused.
        avoid_ambiguous: bool,
    },
    /// Random words from the EFF long list.
    Passphrase {
        /// 3 to 20.
        words: usize,
        /// Between words: up to 3 characters.
        separator: String,
        /// Capitalize each word.
        capitalize: bool,
        /// Add one random digit to one random word.
        digit: bool,
    },
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self::Password {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

/// A uniform index below `n` (n ≥ 1) by rejection sampling over `u32`.
fn below(n: usize) -> Result<usize, Error> {
    let n = u32::try_from(n).map_err(|_| Error::InvalidInput)?;
    let limit = u32::MAX - u32::MAX % n;
    loop {
        let x = u32::from_be_bytes(crate::rng::array()?);
        if x < limit {
            return Ok((x % n) as usize);
        }
    }
}

fn words() -> impl Iterator<Item = &'static str> {
    WORDS_RAW.lines()
}

/// The generated value, and its strength in bits (log2 of the number of equally likely
/// outcomes, before the "one of each class" rule).
pub fn generate(o: &GeneratorOptions) -> Result<(Zeroizing<String>, f64), Error> {
    match o {
        GeneratorOptions::Password {
            length,
            lower,
            upper,
            digits,
            symbols,
            avoid_ambiguous,
        } => {
            if !(8..=128).contains(length) {
                return Err(Error::InvalidInput);
            }
            let classes: Vec<Vec<char>> = [
                (lower, LOWER),
                (upper, UPPER),
                (digits, DIGITS),
                (symbols, SYMBOLS),
            ]
            .into_iter()
            .filter(|(on, _)| **on)
            .map(|(_, set)| {
                set.chars()
                    .filter(|c| !*avoid_ambiguous || !AMBIGUOUS.contains(*c))
                    .collect()
            })
            .collect();
            if classes.is_empty() {
                return Err(Error::InvalidInput);
            }
            let all: Vec<char> = classes.concat();
            // Redraw until every chosen class appears; with 8 or more characters this ends
            // quickly, and the result stays uniform over the accepted strings.
            loop {
                let mut s = Zeroizing::new(String::with_capacity(*length));
                for _ in 0..*length {
                    s.push(all[below(all.len())?]);
                }
                if classes.iter().all(|c| s.chars().any(|x| c.contains(&x))) {
                    let bits = *length as f64 * (all.len() as f64).log2();
                    return Ok((s, bits));
                }
            }
        }
        GeneratorOptions::Passphrase {
            words: n,
            separator,
            capitalize,
            digit,
        } => {
            if !(3..=20).contains(n) || separator.chars().count() > 3 {
                return Err(Error::InvalidInput);
            }
            let mut chosen: Vec<Zeroizing<String>> = Vec::with_capacity(*n);
            for _ in 0..*n {
                let w = words().nth(below(WORD_COUNT)?).ok_or(Error::Internal)?;
                let mut w = Zeroizing::new(w.to_string());
                if *capitalize {
                    let first = w[..1].to_ascii_uppercase();
                    w.replace_range(..1, &first);
                }
                chosen.push(w);
            }
            let mut bits = *n as f64 * (WORD_COUNT as f64).log2();
            if *digit {
                let i = below(*n)?;
                let d = below(10)?;
                chosen[i].push(char::from(b'0' + d as u8));
                bits += (*n as f64).log2() + 10f64.log2();
            }
            let mut s = Zeroizing::new(String::new());
            for (i, w) in chosen.iter().enumerate() {
                if i > 0 {
                    s.push_str(separator);
                }
                s.push_str(w);
            }
            Ok((s, bits))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_list() {
        let w: Vec<&str> = words().collect();
        assert_eq!(w.len(), WORD_COUNT);
        assert_eq!(w[0], "abacus");
        assert_eq!(w[WORD_COUNT - 1], "zoom");
        let mut sorted = w.clone();
        sorted.dedup();
        assert_eq!(sorted.len(), WORD_COUNT);
    }

    #[test]
    fn passwords_and_passphrases() {
        let (p, bits) = generate(&GeneratorOptions::default()).unwrap();
        assert_eq!(p.chars().count(), 20);
        assert!(bits > 120.0);
        let (p, _) = generate(&GeneratorOptions::Password {
            length: 8,
            lower: false,
            upper: false,
            digits: true,
            symbols: false,
            avoid_ambiguous: true,
        })
        .unwrap();
        assert!(p.chars().all(|c| "23456789".contains(c)));
        let (p, bits) = generate(&GeneratorOptions::Passphrase {
            words: 6,
            separator: "-".into(),
            capitalize: true,
            digit: true,
        })
        .unwrap();
        // Four EFF words hold a hyphen themselves (drop-down, felt-tip, t-shirt, yo-yo).
        let parts = p.split('-').count();
        assert!((6..=12).contains(&parts), "{parts}");
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(bits > 77.0);
        assert!(
            generate(&GeneratorOptions::Password {
                length: 7,
                lower: true,
                upper: false,
                digits: false,
                symbols: false,
                avoid_ambiguous: false,
            })
            .is_err()
        );
    }

    #[test]
    fn uniform_below() {
        let mut counts = [0u32; 3];
        for _ in 0..3000 {
            counts[below(3).unwrap()] += 1;
        }
        assert!(counts.iter().all(|&c| (850..1150).contains(&c)));
    }
}

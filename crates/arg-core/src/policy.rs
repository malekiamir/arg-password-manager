//! The master-password policy (02 section 3.1, step 1; DESIGN section 4.8): at least 12
//! characters after normalization, a `zxcvbn` strength estimate, and the breach check.
//!
//! The breach check is a k-anonymity range query to Have I Been Pwned's Pwned Passwords: the
//! first 5 hex digits of SHA-1 of the password, with padded responses. The app supplies the
//! transport, bound to that service's host and separate from Arg's connection (02 section 3.1,
//! step 1: never through Arg's servers, never with an Arg identifier).
//!
//! Policy in M1: a password shorter than 12 characters, estimated at `zxcvbn` score 0 or 1, or
//! found in the breach corpus is refused. A check that cannot reach the service does not block
//! sign-up; the result says so.

use sha1::Digest as _;
use zeroize::Zeroizing;

use crate::transport::{Request, Transport};
use crate::{Error, password};

/// The breach-check service, named on the sign-up screen.
pub const BREACH_SERVICE: &str = "Have I Been Pwned, Pwned Passwords (api.pwnedpasswords.com)";
/// The lowest `zxcvbn` score accepted.
pub const MIN_SCORE: u8 = 2;
/// `zxcvbn` reads at most this many characters; longer passwords are estimated on the prefix,
/// which only lowers the estimate.
const ESTIMATE_MAX: usize = 100;

/// The breach check's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Breach {
    /// Not in the corpus.
    NotFound,
    /// In the corpus this many times.
    Found(u64),
    /// The service could not be reached or answered badly.
    Unavailable,
    /// No breach service is configured.
    NotChecked,
}

/// What `check_password` returns.
#[derive(Clone, Debug, PartialEq)]
pub struct PasswordCheck {
    /// At least 12 characters after normalization.
    pub long_enough: bool,
    /// `zxcvbn` score, 0 to 4.
    pub score: u8,
    /// `zxcvbn`'s log10 of the guesses needed.
    pub guesses_log10: f64,
    /// `zxcvbn`'s warning, if any.
    pub warning: Option<String>,
    /// `zxcvbn`'s suggestions.
    pub suggestions: Vec<String>,
    /// The breach check.
    pub breach: Breach,
    /// Whether sign-up accepts it.
    pub acceptable: bool,
}

/// The strength estimate, with the account's email as a user input.
pub(crate) fn estimate(pw: &str, email: Option<&str>) -> (u8, f64, Option<String>, Vec<String>) {
    let pw: Zeroizing<String> = Zeroizing::new(pw.chars().take(ESTIMATE_MAX).collect());
    let mut inputs: Vec<&str> = Vec::new();
    if let Some(e) = email {
        inputs.push(e);
        inputs.extend(e.split(['@', '.', '_', '-', '+']).filter(|p| p.len() > 2));
    }
    let e = zxcvbn::zxcvbn(&pw, &inputs);
    let (warning, suggestions) = match e.feedback() {
        Some(f) => (
            f.warning().map(|w| w.to_string()),
            f.suggestions().iter().map(|s| s.to_string()).collect(),
        ),
        None => (None, Vec::new()),
    };
    (u8::from(e.score()), e.guesses_log10(), warning, suggestions)
}

/// The k-anonymity range query. Only the 5-digit prefix leaves the device.
pub(crate) fn breach(t: Option<&dyn Transport>, pw: &str) -> Breach {
    let Some(t) = t else {
        return Breach::NotChecked;
    };
    let digest = sha1::Sha1::digest(pw.as_bytes());
    let hex: Zeroizing<String> =
        Zeroizing::new(digest.iter().map(|b| format!("{b:02X}")).collect());
    let (prefix, suffix) = hex.split_at(5);
    let resp = t.send(Request {
        method: "GET",
        path: format!("/range/{prefix}"),
        headers: vec![("add-padding", "true".into())],
        body: Vec::new(),
    });
    let body = match resp {
        Ok(r) if r.status == 200 => r.body,
        _ => return Breach::Unavailable,
    };
    let Ok(text) = std::str::from_utf8(&body) else {
        return Breach::Unavailable;
    };
    for line in text.lines() {
        let Some((s, n)) = line.trim().split_once(':') else {
            return Breach::Unavailable;
        };
        if s.eq_ignore_ascii_case(suffix) {
            // Padding entries carry a count of 0.
            return match n.trim().parse::<u64>() {
                Ok(0) => Breach::NotFound,
                Ok(n) => Breach::Found(n),
                Err(_) => Breach::Unavailable,
            };
        }
    }
    Breach::NotFound
}

/// The whole policy.
pub(crate) fn check(pw: &str, email: Option<&str>, t: Option<&dyn Transport>) -> PasswordCheck {
    let long_enough = password::check_policy(pw).is_ok();
    let (score, guesses_log10, warning, suggestions) = estimate(pw, email);
    let breach = breach(t, pw);
    let acceptable = long_enough && score >= MIN_SCORE && !matches!(breach, Breach::Found(_));
    PasswordCheck {
        long_enough,
        score,
        guesses_log10,
        warning,
        suggestions,
        breach,
        acceptable,
    }
}

/// Sign-up's gate: `PasswordPolicy` unless [`check`] accepts.
pub(crate) fn enforce(
    pw: &str,
    email: Option<&str>,
    t: Option<&dyn Transport>,
) -> Result<(), Error> {
    if check(pw, email, t).acceptable {
        Ok(())
    } else {
        Err(Error::PasswordPolicy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::Response;

    struct Fake(String);
    impl Transport for Fake {
        fn send(&self, req: Request) -> Result<Response, Error> {
            assert_eq!(req.path.len(), "/range/".len() + 5);
            assert!(req.headers.contains(&("add-padding", "true".into())));
            Ok(Response {
                status: 200,
                body: self.0.clone().into_bytes(),
            })
        }
    }

    #[test]
    fn breach_and_strength() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
        let t = Fake("003D68EB55068C33ACE09247EE4C639306B:0\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n".into());
        assert_eq!(breach(Some(&t), "password"), Breach::Found(9_545_824));
        let t = Fake("1E4C9B93F3F0682250B6CF8331B7EE68FD8:0\r\n".into());
        assert_eq!(breach(Some(&t), "password"), Breach::NotFound);
        assert_eq!(breach(None, "password"), Breach::NotChecked);
        let weak = check("passwordpassword", None, None);
        assert!(weak.long_enough && weak.score < MIN_SCORE && !weak.acceptable);
        let strong = check("correct horse battery staple violin", None, None);
        assert!(strong.acceptable, "{strong:?}");
        assert!(!check("Tr0ub4dor&3", None, None).long_enough);
    }
}

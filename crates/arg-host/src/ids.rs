//! Arg's extensions. The helper and the app each check the id against this list, which is compiled
//! into both (08 section 3.2, items 2 and 4).

use arg_proto::extension::ExtensionId;

/// The helper's name: what the extension asks the browser for, and what the registration file is
/// called (`dev.arg.host.json`). The extension's build reads this and the key below from here.
pub const HOST: &str = "dev.arg.host";
/// The extension's development build for Chromium browsers. The browser computes the id from
/// [`DEV_CHROMIUM_KEY`].
pub const DEV_CHROMIUM: &str = "fhdgonafedlecfpmcmbkdahdkbipcfbh";
/// `key` in that build's `manifest.json`: a public key, which gives the extension the same id on
/// every computer. Its private half was never stored. Anybody can use this key for an extension of
/// their own, so the id says nothing about who is calling (docs/m3/DESIGN.md section 3).
pub const DEV_CHROMIUM_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqMqN0nfH5YaAtzBc3LBOI+E8iAvJLgmSDjr7leWaNt2SlAOSWSsoSaqKhf2vrlMGIlYzssszPyxzhP+7BecwaHn2Evf0bMq5yQR0lrjn/OCKh6W5YEnoN0ssGLXVRWa5Iugl8oY5g7BiN1g8ZyP2s6rYZ0fndA+8sy9SM1mA5nTFpQWXFtLjM/iNhtgjaEBUaGtsgCZzIdbaIJ1kLW/DMdu4vmcVWsDEildB9az7iR2cusK+5HYOFzWoKGUD0uvMxBY5M3n7ihqt589acfjLgl2egI3vK60OM6zvQhxkS0aOuttXBCTE1ikL+e7GP319T9JNnRx841IFNMK0eTEgfwIDAQAB";
/// The development build for Firefox, where the manifest names the id.
pub const DEV_FIREFOX: &str = "arg-dev@arg.invalid";

/// The extension for Chromium browsers. The ids from the browsers' stores come with the release
/// (M5); until then a release build knows none.
pub fn chromium() -> Option<&'static str> {
    cfg!(debug_assertions).then_some(DEV_CHROMIUM)
}

/// The extension for Firefox, as [`chromium`].
pub fn firefox() -> Option<&'static str> {
    cfg!(debug_assertions).then_some(DEV_FIREFOX)
}

/// Whether `id` is one of Arg's extensions.
pub fn is_ours(id: &str) -> bool {
    [chromium(), firefox()].contains(&Some(id))
}

/// The extension that the browser started the helper for, if it is one of Arg's. `args` are the
/// program's arguments, its own name first: Chromium browsers pass the extension's origin next,
/// Firefox the path of the registration file and then the extension's id.
pub fn from_arguments(mut args: impl Iterator<Item = String>) -> Option<ExtensionId> {
    let (first, second) = (args.nth(1)?, args.next());
    let id = match first.strip_prefix("chrome-extension://") {
        Some(origin) => origin.strip_suffix('/')?.to_owned(),
        None => second?,
    };
    crate::id(&id).filter(|id| is_ours(id.as_str()))
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use sha2::{Digest, Sha256};

    use super::*;

    /// Chromium's rule: the first 16 bytes of the key's SHA-256, each half byte as a letter from
    /// `a` to `p`.
    #[test]
    fn the_id_belongs_to_the_key() {
        let hash = Sha256::digest(STANDARD.decode(DEV_CHROMIUM_KEY).unwrap());
        let half = |n: u8| char::from(b'a' + n);
        let id: String = hash[..16]
            .iter()
            .flat_map(|b| [half(b >> 4), half(b & 15)])
            .collect();
        assert_eq!(id, DEV_CHROMIUM);
    }

    #[test]
    fn the_browsers_arguments() {
        let read = |args: &[&str]| {
            from_arguments(args.iter().map(|a| (*a).to_string())).map(|id| id.as_str().to_owned())
        };
        let origin = format!("chrome-extension://{DEV_CHROMIUM}/");
        assert_eq!(read(&["arg-host", &origin]).as_deref(), Some(DEV_CHROMIUM));
        // Chrome on Windows adds its window.
        let window = "--parent-window=1234";
        assert_eq!(
            read(&["arg-host", &origin, window]).as_deref(),
            Some(DEV_CHROMIUM)
        );
        let file = "/home/a/.mozilla/native-messaging-hosts/dev.arg.host.json";
        assert_eq!(
            read(&["arg-host", file, DEV_FIREFOX]).as_deref(),
            Some(DEV_FIREFOX)
        );
        let other = format!("chrome-extension://{}/", "a".repeat(32));
        for args in [
            &[][..],
            &["arg-host"],
            &["arg-host", &other],
            &["arg-host", &origin[..origin.len() - 1]],
            &["arg-host", DEV_CHROMIUM],
            &["arg-host", file],
            &["arg-host", file, "someone@example.org"],
        ] {
            assert_eq!(read(args), None, "{args:?}");
        }
    }
}

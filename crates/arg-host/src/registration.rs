//! The file that tells a browser where the helper is and which extensions may use it (08 section
//! 3.1, item 1). Arg's window writes it when the user turns a browser on there, and deletes it when
//! they turn the browser off. Nothing else does.
//!
//! Each browser looks in a folder of its own. On Windows the place is the registry (M3 WP11).

use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::ids;

/// A browser that Arg's extension is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Browser {
    /// Google Chrome.
    Chrome,
    /// Mozilla Firefox.
    Firefox,
    /// Microsoft Edge.
    Edge,
    /// Brave.
    Brave,
    /// Vivaldi.
    Vivaldi,
    /// Chromium.
    Chromium,
}

/// How a system knows a browser: the program, and the folder in the user's home where the browser
/// looks for helpers. The sources are in docs/m3/DESIGN.md section 13.
struct Traces {
    programs: &'static [&'static str],
    folder: &'static str,
}

const fn traces(programs: &'static [&'static str], folder: &'static str) -> Traces {
    Traces { programs, folder }
}

impl Browser {
    /// All of them, in the order in which Arg shows them.
    pub const ALL: [Self; 6] = [
        Self::Chrome,
        Self::Firefox,
        Self::Edge,
        Self::Brave,
        Self::Vivaldi,
        Self::Chromium,
    ];

    /// Its name in Arg's own calls.
    pub fn code(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Edge => "edge",
            Self::Brave => "brave",
            Self::Vivaldi => "vivaldi",
            Self::Chromium => "chromium",
        }
    }

    /// The browser with that [`Browser::code`].
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.code() == code)
    }

    /// Its name for people.
    pub fn name(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Firefox => "Firefox",
            Self::Edge => "Microsoft Edge",
            Self::Brave => "Brave",
            Self::Vivaldi => "Vivaldi",
            Self::Chromium => "Chromium",
        }
    }

    #[cfg(target_os = "macos")]
    fn traces(self) -> Traces {
        match self {
            Self::Chrome => traces(
                &["Google Chrome.app"],
                "Library/Application Support/Google/Chrome/NativeMessagingHosts",
            ),
            Self::Firefox => traces(
                &["Firefox.app"],
                "Library/Application Support/Mozilla/NativeMessagingHosts",
            ),
            Self::Edge => traces(
                &["Microsoft Edge.app"],
                "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
            ),
            Self::Brave => traces(
                &["Brave Browser.app"],
                "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            ),
            Self::Vivaldi => traces(
                &["Vivaldi.app"],
                "Library/Application Support/Vivaldi/NativeMessagingHosts",
            ),
            Self::Chromium => traces(
                &["Chromium.app"],
                "Library/Application Support/Chromium/NativeMessagingHosts",
            ),
        }
    }

    /// Has not run on Linux yet (M3 WP11), which also has to look at browsers in a Snap or Flatpak.
    #[cfg(not(target_os = "macos"))]
    fn traces(self) -> Traces {
        match self {
            Self::Chrome => traces(
                &["google-chrome", "google-chrome-stable"],
                ".config/google-chrome/NativeMessagingHosts",
            ),
            Self::Firefox => traces(&["firefox"], ".mozilla/native-messaging-hosts"),
            Self::Edge => traces(
                &["microsoft-edge", "microsoft-edge-stable"],
                ".config/microsoft-edge/NativeMessagingHosts",
            ),
            Self::Brave => traces(
                &["brave-browser", "brave"],
                ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            ),
            Self::Vivaldi => traces(
                &["vivaldi", "vivaldi-stable"],
                ".config/vivaldi/NativeMessagingHosts",
            ),
            Self::Chromium => traces(
                &["chromium", "chromium-browser"],
                ".config/chromium/NativeMessagingHosts",
            ),
        }
    }
}

/// Which helper a browser would start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// None.
    Off,
    /// This copy's.
    On,
    /// One that another copy or version of Arg put there. Turning the browser on replaces it.
    Other,
}

/// What the place of the helper means for a browser that starts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    /// Nothing special.
    Fine,
    /// macOS asks the user whether the helper may use the files of this folder, which it is in, and
    /// does not start it before the answer. It asks once for each version of the helper. It does
    /// the same for iCloud Drive and network drives, from which nobody runs Arg.
    Asks(&'static str),
    /// macOS runs a downloaded app from a place that is gone when it ends, until the user has moved
    /// the app. A browser could not find the helper there again.
    Temporary,
}

/// Where the browsers of a user look, and the helper that they are to start.
pub struct Places {
    home: PathBuf,
    helper: PathBuf,
    /// Where programs are.
    programs: Vec<PathBuf>,
}

impl Places {
    /// This user's, with the helper next to the running program. `None` where Arg cannot tell or
    /// does not support it yet (Windows, M3 WP11).
    pub fn here() -> Option<Self> {
        if cfg!(windows) {
            return None;
        }
        let home = std::env::home_dir().filter(|h| h.is_absolute())?;
        // Without links, so that the same copy gives the same path however it was started.
        let me = fs::canonicalize(std::env::current_exe().ok()?).ok()?;
        let programs = if cfg!(target_os = "macos") {
            vec!["/Applications".into(), home.join("Applications")]
        } else {
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect()
        };
        Some(Self::new(home, me.with_file_name("arg-host"), programs))
    }

    /// [`Places::here`] for other folders, for tests.
    pub fn new(home: PathBuf, helper: PathBuf, programs: Vec<PathBuf>) -> Self {
        Self {
            home,
            helper,
            programs,
        }
    }

    /// Whether the helper is there.
    pub fn has_helper(&self) -> bool {
        self.helper.is_file()
    }

    /// See [`Location`].
    pub fn location(&self) -> Location {
        if !cfg!(target_os = "macos") {
            return Location::Fine;
        }
        if self.helper.iter().any(|part| part == "AppTranslocation") {
            return Location::Temporary;
        }
        ["Desktop", "Documents", "Downloads"]
            .into_iter()
            .find(|folder| self.helper.starts_with(self.home.join(folder)))
            .map_or(Location::Fine, Location::Asks)
    }

    /// Whether the browser is installed, as far as Arg can see. The folder where it looks for
    /// helpers says nothing: other programs make it in advance.
    pub fn is_installed(&self, browser: Browser) -> bool {
        let there = |folder: &PathBuf| {
            let mut names = browser.traces().programs.iter();
            names.any(|name| folder.join(name).exists())
        };
        self.programs.iter().any(there)
    }

    /// The browser's file for Arg.
    pub fn file(&self, browser: Browser) -> PathBuf {
        let folder = self.home.join(browser.traces().folder);
        folder.join(format!("{}.json", ids::HOST))
    }

    /// What the file says. `None` if this build has no extension to name, or if the path of the
    /// helper cannot be written in JSON.
    fn text(&self, browser: Browser) -> Option<Vec<u8>> {
        let (who, ids) = match browser {
            Browser::Firefox => ("allowed_extensions", vec![ids::firefox()?.to_owned()]),
            _ => {
                let origin = format!("chrome-extension://{}/", ids::chromium()?);
                ("allowed_origins", vec![origin])
            }
        };
        let file = json!({
            "name": ids::HOST,
            "description": "Arg",
            "path": self.helper.to_str()?,
            "type": "stdio",
            who: ids,
        });
        Some(format!("{file:#}\n").into_bytes())
    }

    /// See [`State`].
    pub fn state(&self, browser: Browser) -> State {
        match fs::read(self.file(browser)) {
            Ok(there) if Some(&there) == self.text(browser).as_ref() => State::On,
            Err(e) if e.kind() == ErrorKind::NotFound => State::Off,
            _ => State::Other,
        }
    }

    /// Lets the browser start the helper, or no longer. `Unsupported` if this copy of Arg cannot
    /// be registered, and `NotFound` if its helper is missing.
    pub fn set(&self, browser: Browser, on: bool) -> io::Result<()> {
        let file = self.file(browser);
        if !on {
            return match fs::remove_file(file) {
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                r => r,
            };
        }
        let text = self.text(browser).ok_or(ErrorKind::Unsupported)?;
        if self.location() == Location::Temporary {
            return Err(ErrorKind::Unsupported.into());
        }
        if !self.has_helper() {
            return Err(ErrorKind::NotFound.into());
        }
        fs::create_dir_all(file.parent().ok_or(ErrorKind::InvalidInput)?)?;
        // The browser finds the old file or the new one, never a part of it.
        let new = file.with_extension("json.new");
        write(&new, &text)
            .and_then(|()| fs::rename(&new, &file))
            .inspect_err(|_| {
                let _ = fs::remove_file(&new);
            })
    }
}

fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(all(test, unix))]
mod tests {
    use serde_json::Value;

    use super::*;

    /// A home folder of its own, with a helper and the programs folder in it.
    struct Home(PathBuf);

    impl Home {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("arg-places-{name}-{}", std::process::id()));
            fs::create_dir_all(dir.join("programs")).unwrap();
            fs::write(dir.join("arg-host"), "").unwrap();
            Self(dir)
        }

        fn places(&self, helper: &str) -> Places {
            let programs = vec![self.0.join("none"), self.0.join("programs")];
            Places::new(self.0.clone(), self.0.join(helper), programs)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_browser_is_turned_on_and_off() {
        let home = Home::new("set");
        let p = home.places("arg-host");
        for b in Browser::ALL {
            assert_eq!(Browser::from_code(b.code()), Some(b));
            assert_eq!(p.state(b), State::Off);
            // Off already, and the browser's folder is not even there.
            p.set(b, false).unwrap();
            assert!(!p.file(b).parent().unwrap().exists());
            p.set(b, true).unwrap();
            assert_eq!(p.state(b), State::On);

            let file: Value = serde_json::from_slice(&fs::read(p.file(b)).unwrap()).unwrap();
            let (who, id, not) = match b {
                Browser::Firefox => (
                    "allowed_extensions",
                    ids::DEV_FIREFOX.to_owned(),
                    "allowed_origins",
                ),
                _ => (
                    "allowed_origins",
                    format!("chrome-extension://{}/", ids::DEV_CHROMIUM),
                    "allowed_extensions",
                ),
            };
            assert_eq!(file[who], json!([id]));
            assert!(file.get(not).is_none());
            assert_eq!(file["name"], "dev.arg.host");
            assert_eq!(file["type"], "stdio");
            assert_eq!(
                Path::new(file["path"].as_str().unwrap()),
                home.0.join("arg-host")
            );
            // Nothing else is in the folder.
            let folder = fs::read_dir(p.file(b).parent().unwrap()).unwrap();
            assert_eq!(folder.count(), 1);
        }
        for b in Browser::ALL {
            p.set(b, false).unwrap();
            assert_eq!(p.state(b), State::Off);
            // The browser's own folder stays.
            assert!(p.file(b).parent().unwrap().is_dir());
        }
        assert_eq!(Browser::from_code("safari"), None);
    }

    /// Two copies of Arg: the browser starts the helper of the one that was turned on last.
    #[test]
    fn another_copy_of_arg_is_told_apart() {
        let home = Home::new("other");
        fs::create_dir(home.0.join("old")).unwrap();
        fs::write(home.0.join("old/arg-host"), "").unwrap();
        let (this, old) = (home.places("arg-host"), home.places("old/arg-host"));
        let b = Browser::Vivaldi;
        old.set(b, true).unwrap();
        assert_eq!((this.state(b), old.state(b)), (State::Other, State::On));
        this.set(b, true).unwrap();
        assert_eq!((this.state(b), old.state(b)), (State::On, State::Other));
        // Damaged, or written by another version.
        fs::write(this.file(b), "{").unwrap();
        assert_eq!(this.state(b), State::Other);
        this.set(b, false).unwrap();
        assert_eq!(this.state(b), State::Off);

        // Without a helper nothing is written.
        let none = home.places("none/arg-host");
        assert!(!none.has_helper() && this.has_helper());
        let e = none.set(b, true).unwrap_err();
        assert_eq!((e.kind(), this.state(b)), (ErrorKind::NotFound, State::Off));
    }

    #[test]
    fn installed_browsers_are_found() {
        let home = Home::new("found");
        let p = home.places("arg-host");
        let found = || Browser::ALL.map(|b| p.is_installed(b));
        assert_eq!(found(), [false; 6]);
        // The folder for helpers does not count.
        p.set(Browser::Edge, true).unwrap();
        assert_eq!(found(), [false; 6]);
        let name = Browser::Vivaldi.traces().programs[0];
        fs::create_dir(home.0.join("programs").join(name)).unwrap();
        assert_eq!(found(), [false, false, false, false, true, false]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn where_macos_asks_or_loses_the_helper() {
        let home = Home::new("where");
        let location = |helper: &str| home.places(helper).location();
        assert_eq!(location("arg-host"), Location::Fine);
        assert_eq!(location("Desktops/arg-host"), Location::Fine);
        assert_eq!(
            location("Desktop/Arg/target/debug/arg-host"),
            Location::Asks("Desktop")
        );
        assert_eq!(
            location("Downloads/Arg.app/Contents/MacOS/arg-host"),
            Location::Asks("Downloads")
        );
        assert_eq!(
            location("/Applications/Arg.app/Contents/MacOS/arg-host"),
            Location::Fine
        );
        let gone =
            "/private/var/folders/x/T/AppTranslocation/1-2/d/Arg.app/Contents/MacOS/arg-host";
        assert_eq!(location(gone), Location::Temporary);
        let e = home.places(gone).set(Browser::Chrome, true).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported);
    }
}

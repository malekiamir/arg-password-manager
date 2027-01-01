//! What tells a browser where the helper is and which extensions may use it (08 section 3.1, item
//! 1). Arg's window writes it when the user turns a browser on there, and removes it when they turn
//! the browser off. Nothing else does.
//!
//! It is a file. On macOS and Linux a browser looks for it in a folder that it knows, and on Windows
//! the registry names it. Some browsers look where another one does, so Arg can only turn them on
//! together ([`Browser::together`]).

use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use arg_host::ids;
use serde_json::json;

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

/// How a system knows a browser. The sources are in docs/m3/DESIGN.md section 13.
struct Traces {
    /// Its program, in one of the folders of [`Places`].
    programs: &'static [&'static str],
    /// Where it looks for helpers: a folder, or on Windows a key of the user's registry.
    place: &'static str,
}

const fn traces(programs: &'static [&'static str], place: &'static str) -> Traces {
    Traces { programs, place }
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

    /// This browser and the others that look where it does.
    pub fn together(self) -> impl Iterator<Item = Self> {
        let all = Self::ALL.into_iter();
        all.filter(move |b| b.traces().place == self.traces().place)
    }

    /// Folders in `~/Library/Application Support`. Brave looks where Chrome does.
    #[cfg(target_os = "macos")]
    fn traces(self) -> Traces {
        match self {
            Self::Chrome => traces(&["Google Chrome.app"], "Google/Chrome/NativeMessagingHosts"),
            Self::Firefox => traces(&["Firefox.app"], "Mozilla/NativeMessagingHosts"),
            Self::Edge => traces(
                &["Microsoft Edge.app"],
                "Microsoft Edge/NativeMessagingHosts",
            ),
            Self::Brave => traces(&["Brave Browser.app"], "Google/Chrome/NativeMessagingHosts"),
            Self::Vivaldi => traces(&["Vivaldi.app"], "Vivaldi/NativeMessagingHosts"),
            Self::Chromium => traces(&["Chromium.app"], "Chromium/NativeMessagingHosts"),
        }
    }

    /// Folders in `~/.config`, and for Firefox in the home folder. The names with dots are those
    /// that Flatpak gives.
    #[cfg(target_os = "linux")]
    fn traces(self) -> Traces {
        match self {
            Self::Chrome => traces(
                &["google-chrome", "google-chrome-stable", "com.google.Chrome"],
                "google-chrome/NativeMessagingHosts",
            ),
            Self::Firefox => traces(
                &["firefox", "firefox-esr", "org.mozilla.firefox"],
                ".mozilla/native-messaging-hosts",
            ),
            Self::Edge => traces(
                &[
                    "microsoft-edge",
                    "microsoft-edge-stable",
                    "com.microsoft.Edge",
                ],
                "microsoft-edge/NativeMessagingHosts",
            ),
            Self::Brave => traces(
                &["brave-browser", "brave", "com.brave.Browser"],
                "BraveSoftware/Brave-Browser/NativeMessagingHosts",
            ),
            Self::Vivaldi => traces(
                &["vivaldi", "vivaldi-stable", "com.vivaldi.Vivaldi"],
                "vivaldi/NativeMessagingHosts",
            ),
            Self::Chromium => traces(
                &["chromium", "chromium-browser", "org.chromium.Chromium"],
                "chromium/NativeMessagingHosts",
            ),
        }
    }

    /// Keys of the registry. Brave and Vivaldi look where Chrome does. So does Edge, if it finds
    /// nothing under its own key.
    #[cfg(windows)]
    fn traces(self) -> Traces {
        match self {
            Self::Chrome => traces(
                &[r"Google\Chrome\Application\chrome.exe"],
                r"Google\Chrome\NativeMessagingHosts",
            ),
            Self::Firefox => traces(
                &[r"Mozilla Firefox\firefox.exe"],
                r"Mozilla\NativeMessagingHosts",
            ),
            Self::Edge => traces(
                &[r"Microsoft\Edge\Application\msedge.exe"],
                r"Microsoft\Edge\NativeMessagingHosts",
            ),
            Self::Brave => traces(
                &[r"BraveSoftware\Brave-Browser\Application\brave.exe"],
                r"Google\Chrome\NativeMessagingHosts",
            ),
            Self::Vivaldi => traces(
                &[r"Vivaldi\Application\vivaldi.exe"],
                r"Google\Chrome\NativeMessagingHosts",
            ),
            Self::Chromium => traces(
                &[r"Chromium\Application\chrome.exe"],
                r"Chromium\NativeMessagingHosts",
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
    /// The system keeps Arg out of the browser's folder. From version 27 on, macOS does that with
    /// some browsers until the user allows it in the system's settings.
    Denied,
}

/// Whether a browser is on this computer, as far as Arg can see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installed {
    /// Not where Arg looks.
    No,
    /// Yes.
    Yes,
    /// Only as a Snap or Flatpak. Such a browser runs apart from the rest of the computer. It cannot
    /// start Arg's helper, or only through a system service, and then Arg cannot tell which browser
    /// calls. So Arg does not support them (DECISIONS.md M3-06).
    Apart,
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
    /// Where programs keep what belongs to a user. On Windows Arg's own folder there, for the files
    /// that the registry names.
    settings: PathBuf,
    helper: PathBuf,
    /// Where programs are.
    programs: Vec<PathBuf>,
    /// The key that the browsers' keys are in.
    #[cfg(windows)]
    registry: String,
}

fn folder(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|f| f.is_absolute())
}

impl Places {
    /// This user's, with the helper next to the running program. `None` where Arg cannot tell.
    pub fn here() -> Option<Self> {
        let home = std::env::home_dir().filter(|h| h.is_absolute())?;
        let me = std::env::current_exe().ok()?;
        // Without links, so that the same copy gives the same path however it was started. Windows
        // would write it in a form that not every program there understands.
        let me = if cfg!(windows) {
            me
        } else {
            fs::canonicalize(me).ok()?
        };
        let programs = if cfg!(windows) {
            let all = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"];
            all.into_iter().filter_map(folder).collect()
        } else if cfg!(target_os = "macos") {
            vec!["/Applications".into(), home.join("Applications")]
        } else {
            let path = std::env::var_os("PATH").unwrap_or_default();
            let mut all: Vec<_> = std::env::split_paths(&path).collect();
            all.push("/var/lib/flatpak/exports/bin".into());
            all.push(home.join(".local/share/flatpak/exports/bin"));
            all
        };
        let mut places = Self::new(home, me.with_file_name(HELPER), programs);
        if cfg!(target_os = "linux")
            && let Some(settings) = folder("XDG_CONFIG_HOME")
        {
            places.settings = settings;
        }
        #[cfg(windows)]
        {
            places.settings = folder("LOCALAPPDATA")?.join(arg_host::FOLDER);
            places = places.in_browsers_registry();
        }
        Some(places)
    }

    /// [`Places::here`] for other folders, for tests. On Windows no browser looks where this
    /// writes.
    pub fn new(home: PathBuf, helper: PathBuf, programs: Vec<PathBuf>) -> Self {
        Self {
            settings: home.join(if cfg!(target_os = "macos") {
                "Library/Application Support"
            } else {
                ".config"
            }),
            #[cfg(windows)]
            registry: format!(
                r"Software\{}\{}",
                arg_host::FOLDER,
                home.file_name().unwrap_or_default().display()
            ),
            home,
            helper,
            programs,
        }
    }

    /// Writes where the browsers of this Windows user look.
    #[cfg(windows)]
    #[must_use]
    pub fn in_browsers_registry(mut self) -> Self {
        self.registry = "Software".into();
        self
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

    /// See [`Installed`]. The place where a browser looks for helpers says nothing: other programs
    /// make it in advance.
    pub fn installed(&self, browser: Browser) -> Installed {
        let names = browser.traces().programs.iter();
        let mut found = names
            .flat_map(|name| self.programs.iter().map(move |folder| folder.join(name)))
            .filter(|program| program.exists())
            .peekable();
        if found.peek().is_none() {
            Installed::No
        } else if found.all(|program| cfg!(target_os = "linux") && is_apart(&program)) {
            Installed::Apart
        } else {
            Installed::Yes
        }
    }

    /// The browser's file for Arg.
    pub fn file(&self, browser: Browser) -> PathBuf {
        let place = browser.traces().place;
        if cfg!(windows) {
            let name = place.replace(['\\', ' '], "-");
            return self.settings.join("browsers").join(name + ".json");
        }
        let at = if cfg!(target_os = "linux") && browser == Browser::Firefox {
            &self.home
        } else {
            &self.settings
        };
        at.join(place).join(format!("{}.json", ids::HOST))
    }

    /// The key that names the file to the browser.
    #[cfg(windows)]
    fn key(&self, browser: Browser) -> String {
        format!(
            r"{}\{}\{}",
            self.registry,
            browser.traces().place,
            ids::HOST
        )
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

    /// The file that the browser finds.
    fn found(&self, browser: Browser) -> io::Result<PathBuf> {
        #[cfg(windows)]
        return arg_platform::registry::read(&self.key(browser)).map(Into::into);
        #[cfg(not(windows))]
        Ok(self.file(browser))
    }

    /// See [`State`].
    pub fn state(&self, browser: Browser) -> State {
        let found = self.found(browser);
        let text = found.and_then(|file| Ok((fs::read(&file)?, file)));
        match text {
            Ok((text, file))
                if Some(&text) == self.text(browser).as_ref() && file == self.file(browser) =>
            {
                State::On
            }
            Err(e) if e.kind() == ErrorKind::NotFound => State::Off,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => State::Denied,
            _ => State::Other,
        }
    }

    /// Lets the browser start the helper, or no longer, and with it [`Browser::together`].
    /// `Unsupported` if this copy of Arg cannot be registered, `NotFound` if its helper is missing,
    /// and `PermissionDenied` as in [`State::Denied`].
    pub fn set(&self, browser: Browser, on: bool) -> io::Result<()> {
        let gone = |r: io::Result<()>| match r {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            r => r,
        };
        let file = self.file(browser);
        if !on {
            #[cfg(windows)]
            gone(arg_platform::registry::remove(&self.key(browser)))?;
            return gone(fs::remove_file(file));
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
            })?;
        #[cfg(windows)]
        arg_platform::registry::write(
            &self.key(browser),
            file.to_str().ok_or(ErrorKind::Unsupported)?,
        )?;
        Ok(())
    }
}

/// The helper's program, next to Arg's.
const HELPER: &str = if cfg!(windows) {
    "arg-host.exe"
} else {
    "arg-host"
};

/// Whether this program is, or only starts, a browser in a Snap or Flatpak. Ubuntu has packages of
/// the second kind: a few lines that start the Snap.
fn is_apart(program: &Path) -> bool {
    let starts_a_snap = || {
        fs::metadata(program).is_ok_and(|m| m.len() < 4096)
            && fs::read(program).is_ok_and(|text| {
                let name = b"/snap/bin/";
                text.windows(name.len()).any(|part| part == name)
            })
    };
    program
        .iter()
        .any(|part| part == "snap" || part == "flatpak")
        || starts_a_snap()
}

fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    /// A home folder of its own, with a helper and the programs folder in it.
    struct Home(PathBuf);

    impl Home {
        fn new(name: &str) -> Self {
            let name = format!("arg-places-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            fs::create_dir_all(dir.join("programs")).unwrap();
            fs::write(dir.join(HELPER), "").unwrap();
            Self(dir)
        }

        /// `at`: the helper's folder.
        fn places(&self, at: &str) -> Places {
            let programs = vec![self.0.join("none"), self.0.join("programs")];
            Places::new(self.0.clone(), self.0.join(at).join(HELPER), programs)
        }

        fn install(&self, browser: Browser) {
            let name = browser.traces().programs[0];
            fs::create_dir_all(self.0.join("programs").join(name)).unwrap();
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
            #[cfg(windows)]
            let _ = std::process::Command::new("reg")
                .args([
                    "delete",
                    &format!(r"HKCU\{}", self.places("").registry),
                    "/f",
                ])
                .output();
        }
    }

    #[test]
    fn a_browser_is_turned_on_and_off() {
        let home = Home::new("set");
        let p = home.places("");
        for b in Browser::ALL {
            assert_eq!(Browser::from_code(b.code()), Some(b));
            if b.together().next() != Some(b) {
                // It looks where an earlier one does.
                assert_eq!(p.state(b), State::On);
                continue;
            }
            assert_eq!(p.state(b), State::Off);
            // Off already, and the browser's folder is not even there.
            p.set(b, false).unwrap();
            assert!(cfg!(windows) || !p.file(b).parent().unwrap().exists());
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
                home.0.join(HELPER)
            );
            // Nothing else is in the folder.
            let folder = fs::read_dir(p.file(b).parent().unwrap()).unwrap();
            assert!(
                folder
                    .map(|f| f.unwrap().path())
                    .all(|f| f.extension().unwrap() == "json")
            );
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
        fs::write(home.0.join("old").join(HELPER), "").unwrap();
        let (this, old) = (home.places(""), home.places("old"));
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
        let none = home.places("none");
        assert!(!none.has_helper() && this.has_helper());
        let e = none.set(b, true).unwrap_err();
        assert_eq!((e.kind(), this.state(b)), (ErrorKind::NotFound, State::Off));
    }

    /// What macOS 27 does to a browser's folder, as far as rights on files can show it.
    #[test]
    #[cfg(unix)]
    fn a_folder_that_arg_may_not_enter() {
        use std::os::unix::fs::PermissionsExt;
        let home = Home::new("denied");
        let p = home.places("");
        let b = Browser::Chrome;
        p.set(b, true).unwrap();
        let folder = p.file(b).parent().unwrap().to_owned();
        let rights = |mode| fs::set_permissions(&folder, PermissionsExt::from_mode(mode)).unwrap();
        rights(0);
        // The administrator may enter everything.
        let denied = fs::read_dir(&folder).is_err();
        if denied {
            assert_eq!(p.state(b), State::Denied);
            for on in [true, false] {
                let e = p.set(b, on).unwrap_err();
                assert_eq!(e.kind(), ErrorKind::PermissionDenied);
            }
        }
        rights(0o700);
        assert_eq!(p.state(b), State::On);
    }

    /// Where a browser looks, one entry serves it and its relatives.
    #[test]
    fn some_browsers_share_an_entry() {
        let home = Home::new("shared");
        let p = home.places("");
        let of = |b: Browser| b.together().collect::<Vec<_>>();
        let shared = if cfg!(target_os = "macos") {
            vec![Browser::Chrome, Browser::Brave]
        } else if cfg!(windows) {
            vec![Browser::Chrome, Browser::Brave, Browser::Vivaldi]
        } else {
            vec![Browser::Chrome]
        };
        for b in Browser::ALL {
            assert_eq!(
                of(b),
                if shared.contains(&b) {
                    shared.clone()
                } else {
                    vec![b]
                }
            );
        }
        p.set(*shared.last().unwrap(), true).unwrap();
        for b in Browser::ALL {
            assert_eq!(p.state(b) == State::On, shared.contains(&b), "{b:?}");
        }
    }

    #[test]
    fn installed_browsers_are_found() {
        let home = Home::new("found");
        let p = home.places("");
        let found = || Browser::ALL.map(|b| p.installed(b));
        assert_eq!(found(), [Installed::No; 6]);
        // The place for helpers does not count.
        p.set(Browser::Edge, true).unwrap();
        assert_eq!(found(), [Installed::No; 6]);
        home.install(Browser::Vivaldi);
        let mut all = [Installed::No; 6];
        all[4] = Installed::Yes;
        assert_eq!(found(), all);
    }

    /// Ubuntu's `firefox` starts the Snap, and Flatpak puts a starter of its own in its folder.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_snap_or_flatpak_is_told_apart() {
        let home = Home::new("apart");
        let mut p = home.places("");
        let b = Browser::Firefox;
        let starter = home.0.join("programs/firefox");
        fs::write(&starter, "#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
        assert_eq!(p.installed(b), Installed::Apart);
        for place in ["snap/bin", "var/lib/flatpak/exports/bin"] {
            let place = home.0.join(place);
            fs::create_dir_all(&place).unwrap();
            fs::write(place.join("org.mozilla.firefox"), "").unwrap();
            fs::write(place.join("firefox"), "").unwrap();
            p.programs = vec![place];
            assert_eq!(p.installed(b), Installed::Apart);
        }
        // Beside one that is installed as usual it does not matter.
        fs::write(
            &starter,
            "#!/bin/sh\nexec /usr/lib/firefox/firefox \"$@\"\n",
        )
        .unwrap();
        p.programs.push(home.0.join("programs"));
        assert_eq!(p.installed(b), Installed::Yes);
    }

    /// Chrome and its relatives follow `XDG_CONFIG_HOME`, Firefox does not.
    #[test]
    #[cfg(target_os = "linux")]
    fn where_browsers_look_on_linux() {
        let mut p = Places::new("/home/ann".into(), "/opt/arg/arg-host".into(), Vec::new());
        let file = |p: &Places, b| p.file(b).to_str().unwrap().to_owned();
        assert_eq!(
            file(&p, Browser::Chrome),
            "/home/ann/.config/google-chrome/NativeMessagingHosts/dev.arg.host.json"
        );
        p.settings = "/elsewhere".into();
        assert_eq!(
            file(&p, Browser::Chrome),
            "/elsewhere/google-chrome/NativeMessagingHosts/dev.arg.host.json"
        );
        assert_eq!(
            file(&p, Browser::Firefox),
            "/home/ann/.mozilla/native-messaging-hosts/dev.arg.host.json"
        );
    }

    /// The registry names the file, and an entry that names no file starts nothing.
    #[test]
    #[cfg(windows)]
    fn the_registry_names_the_file() {
        use arg_platform::registry;
        let home = Home::new("registry");
        let p = home.places("");
        let b = Browser::Firefox;
        p.set(b, true).unwrap();
        let key = p.key(b);
        assert!(key.ends_with(r"\Mozilla\NativeMessagingHosts\dev.arg.host"));
        assert_eq!(registry::read(&key).unwrap(), p.file(b).to_str().unwrap());
        let copy = home.0.join("copy.json");
        fs::copy(p.file(b), &copy).unwrap();
        registry::write(&key, copy.to_str().unwrap()).unwrap();
        assert_eq!(p.state(b), State::Other);
        fs::remove_file(&copy).unwrap();
        assert_eq!(p.state(b), State::Off);
        p.set(b, true).unwrap();
        assert_eq!(p.state(b), State::On);
        p.set(b, false).unwrap();
        assert_eq!(
            registry::read(&key).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        // The browsers' own keys are elsewhere.
        assert_eq!(
            p.in_browsers_registry().key(b),
            r"Software\Mozilla\NativeMessagingHosts\dev.arg.host"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn where_macos_asks_or_loses_the_helper() {
        let home = Home::new("where");
        let location = |at: &str| home.places(at).location();
        assert_eq!(location(""), Location::Fine);
        assert_eq!(location("Desktops"), Location::Fine);
        assert_eq!(
            location("Desktop/Arg/target/debug"),
            Location::Asks("Desktop")
        );
        assert_eq!(
            location("Downloads/Arg.app/Contents/MacOS"),
            Location::Asks("Downloads")
        );
        assert_eq!(
            location("/Applications/Arg.app/Contents/MacOS"),
            Location::Fine
        );
        let gone = "/private/var/folders/x/T/AppTranslocation/1-2/d/Arg.app/Contents/MacOS";
        assert_eq!(location(gone), Location::Temporary);
        let e = home.places(gone).set(Browser::Chrome, true).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported);
    }
}

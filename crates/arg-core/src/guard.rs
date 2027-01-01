//! Clipboard rules (DESIGN section 4.7) and auto-lock (section 4.6) as core logic. The app
//! supplies the system clipboard and the system's lock events; the core decides when to clear
//! and when to lock.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::Error;
use crate::profile::write_atomic;

/// The system clipboard, as the app provides it.
pub trait Clipboard: Send {
    /// Writes `text` marked concealed and transient, so history managers and cloud sync skip
    /// it (DESIGN section 4.7: the macOS pasteboard types, the Windows formats, the Linux
    /// `x-kde-passwordManagerHint`). Returns a token naming this write: the macOS change
    /// count, the Windows sequence number, or a counter of ownership on Linux.
    fn write_secret(&mut self, text: &str) -> Result<u64, Error>;
    /// Whether the clipboard still holds the write named by `token`.
    fn holds(&mut self, token: u64) -> bool;
    /// Empties the clipboard.
    fn clear(&mut self);
}

/// How long nobody has touched the computer, as the app provides it.
pub trait InputClock: Send {
    /// Since the last key, click or movement in any program. `None` if the system does not say.
    fn since_input(&mut self) -> Option<Duration>;
}

/// A lock trigger the app reports (DESIGN section 4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemEvent {
    /// The system is going to sleep.
    Sleep,
    /// The screen locked.
    ScreenLock,
    /// Another user session became active.
    UserSwitch,
    /// The app is quitting.
    Quit,
}

/// What `settings_get` and `settings_set` carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Lock after this many minutes without use: 1 to 240, default 10.
    pub idle_lock_minutes: u32,
    /// Clear a copied value after this many seconds: 10 to 300, default 30.
    pub clipboard_clear_seconds: u32,
    /// Only use of Arg itself counts for the idle lock, and a fill is one. Otherwise, and by
    /// default, so does all use of the computer, where the app can tell ([`InputClock`]).
    pub only_arg_counts: bool,
    /// Closing the window quits Arg. Otherwise it goes on, so that browsers can fill.
    pub quit_on_close: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            idle_lock_minutes: 10,
            clipboard_clear_seconds: 30,
            only_arg_counts: false,
            quit_on_close: false,
        }
    }
}

impl Settings {
    fn file(dir: &Path) -> std::path::PathBuf {
        dir.join("settings.bin")
    }

    /// Within bounds, or `InvalidInput`.
    pub fn check(&self) -> Result<(), Error> {
        if (1..=240).contains(&self.idle_lock_minutes)
            && (10..=300).contains(&self.clipboard_clear_seconds)
        {
            Ok(())
        } else {
            Err(Error::InvalidInput)
        }
    }

    pub(crate) fn load(dir: &Path) -> Self {
        let Ok(b) = std::fs::read(Self::file(dir)) else {
            return Self::default();
        };
        Self::read(&b).unwrap_or_default()
    }

    fn read(b: &[u8]) -> Option<Self> {
        let (numbers, choices) = b.split_first_chunk::<8>()?;
        let [a, b, c, d, e, f, g, h] = *numbers;
        let yes = |b: u8| (b < 2).then_some(b == 1);
        let (only_arg_counts, quit_on_close) = match *choices {
            // M1 and M2 had no choices to store.
            [] => (false, false),
            [only, quit] => (yes(only)?, yes(quit)?),
            _ => return None,
        };
        let s = Self {
            idle_lock_minutes: u32::from_be_bytes([a, b, c, d]),
            clipboard_clear_seconds: u32::from_be_bytes([e, f, g, h]),
            only_arg_counts,
            quit_on_close,
        };
        s.check().is_ok().then_some(s)
    }

    pub(crate) fn save(&self, dir: &Path) -> Result<(), Error> {
        self.check()?;
        let mut b = self.idle_lock_minutes.to_be_bytes().to_vec();
        b.extend_from_slice(&self.clipboard_clear_seconds.to_be_bytes());
        b.extend([self.only_arg_counts, self.quit_on_close].map(u8::from));
        write_atomic(&Self::file(dir), &b)
    }
}

/// Whoever touched the computer this short a time ago is still there.
const PRESENT: Duration = Duration::from_secs(60);

/// The timers.
pub(crate) struct Guard {
    pub settings: Settings,
    pub clipboard: Option<Box<dyn Clipboard>>,
    pub input_clock: Option<Box<dyn InputClock>>,
    /// The pending clear: the write's token and when to clear it.
    copied: Option<(u64, Instant)>,
    last_input: Instant,
    /// Whether the app delivers lock events (DESIGN section 4.6: otherwise only the idle timer
    /// runs, and settings say so).
    pub events: bool,
}

impl Guard {
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            clipboard: None,
            input_clock: None,
            copied: None,
            last_input: Instant::now(),
            events: false,
        }
    }

    pub fn input(&mut self, now: Instant) {
        self.last_input = now;
    }

    /// A browser got something from Arg, which counts as [`Guard::input`] if somebody is at the
    /// computer. A person who fills has just pressed a button there. A hijacked extension needs
    /// nobody, and could keep Arg unlocked.
    pub fn used(&mut self, now: Instant) {
        if self.since_input().is_none_or(|t| t < PRESENT) {
            self.input(now);
        }
    }

    /// Since the last input to any program, if the app can tell.
    pub fn since_input(&mut self) -> Option<Duration> {
        self.input_clock.as_mut()?.since_input()
    }

    /// Whether there is a clipboard to copy to.
    pub fn can_copy(&self) -> bool {
        self.clipboard.is_some()
    }

    pub fn copy(&mut self, text: &str, now: Instant) -> Result<u64, Error> {
        let c = self.clipboard.as_mut().ok_or(Error::Unsupported)?;
        let token = c.write_secret(text)?;
        let after = Duration::from_secs(u64::from(self.settings.clipboard_clear_seconds));
        self.copied = Some((token, now + after));
        Ok(token)
    }

    /// Clears that write, unless a later one of Arg has replaced it.
    pub fn clear(&mut self, token: u64) {
        if self.copied.is_some_and(|(t, _)| t == token) {
            self.clear_if_ours();
        }
    }

    /// Clears the clipboard if it still holds Arg's write.
    pub fn clear_if_ours(&mut self) {
        if let (Some((token, _)), Some(c)) = (self.copied.take(), self.clipboard.as_mut())
            && c.holds(token)
        {
            c.clear();
        }
    }

    /// Runs the clipboard timer; returns whether the idle timer has run out.
    pub fn tick(&mut self, now: Instant) -> bool {
        if let Some((_, at)) = self.copied
            && now >= at
        {
            self.clear_if_ours();
        }
        let idle = Duration::from_secs(u64::from(self.settings.idle_lock_minutes) * 60);
        // Where the system does not say what else was used, the stricter rule holds.
        now.duration_since(self.last_input) >= idle
            && (self.settings.only_arg_counts || self.since_input().is_none_or(|t| t >= idle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_files_of_every_age_are_read() {
        let s = |only_arg_counts, quit_on_close| Settings {
            idle_lock_minutes: 5,
            clipboard_clear_seconds: 60,
            only_arg_counts,
            quit_on_close,
        };
        // M1 and M2 wrote the two numbers only.
        let numbers = [0, 0, 0, 5, 0, 0, 0, 60];
        assert_eq!(Settings::read(&numbers), Some(s(false, false)));

        let dir = std::env::temp_dir().join(format!("arg-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (only, quit) in [(false, false), (false, true), (true, false), (true, true)] {
            s(only, quit).save(&dir).unwrap();
            assert_eq!(Settings::load(&dir), s(only, quit));
        }
        std::fs::write(Settings::file(&dir), [numbers.as_slice(), &[1]].concat()).unwrap();
        assert_eq!(Settings::load(&dir), Settings::default());
        std::fs::remove_dir_all(&dir).unwrap();

        let with = |choices: &[u8]| Settings::read(&[&numbers, choices].concat());
        assert_eq!(with(&[1, 0]), Some(s(true, false)));
        for damaged in [&[0][..], &[2, 0], &[0, 2], &[0, 0, 0]] {
            assert_eq!(with(damaged), None, "{damaged:?}");
        }
        for damaged in [&[][..], &numbers[..7], &[0, 0, 0, 0, 0, 0, 0, 60], &[0; 10]] {
            assert_eq!(Settings::read(damaged), None, "{damaged:?}");
        }
    }
}

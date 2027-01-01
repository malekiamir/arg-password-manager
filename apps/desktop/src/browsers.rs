//! The M3 commands (docs/m3/DESIGN.md section 7): which browsers may start Arg's helper, connecting
//! one with a code, the connected ones, the list of fills, the question after a limit; and
//! quitting, which closing the window no longer does.
//!
//! The rules of src/commands.rs hold. No command returns a password. The code for a browser
//! reaches the page to be shown: it works once, for two minutes, and only until the user leaves
//! that screen.

use std::io::ErrorKind;

use arg_connect::registration::{Browser, Installed, Location, Places, State as Registered};
use arg_connect::{Connector, Ended, Pairing};
use arg_core::{BrowserInfo, Error, Limit};
use arg_proto::extension::RequestType;
use serde::Serialize;
use tauri::{AppHandle, State, Webview};

use crate::commands::{AppState, CmdError, Mode, Res, bad_input};

/// Runs `f`, which reads or writes files, on a thread that may wait.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|_| CmdError::new("Internal", None))?
        .map_err(CmdError::from)
}

#[derive(Debug, Serialize)]
pub struct ProgramDto {
    pub code: &'static str,
    /// More than one for browsers that look for the helper in the same place and so share a switch.
    pub names: Vec<&'static str>,
    /// Whether they start the helper: "off", "on", "other" for the helper of another copy of Arg, or
    /// "denied" if the system keeps Arg out of their folder.
    pub state: &'static str,
    /// Installed as a Snap or Flatpak, where Arg does not work.
    pub apart: bool,
}

#[derive(Debug, Serialize)]
pub struct ConnectedDto {
    pub id: String,
    pub program: String,
    pub paired_at: u64,
    pub last_used: Option<u64>,
    /// The limits are lifted until then.
    pub lifted_until: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct BrowsersDto {
    /// The installed browsers, and any other that is not "off".
    pub programs: Vec<ProgramDto>,
    /// "ready"; "asks", if macOS asks the user about `folder` first; "missing"; "temporary", if Arg
    /// has to be moved to a lasting place first; or "unsupported" on this system.
    pub helper: &'static str,
    /// The folder of this user that Arg runs from: "Desktop", "Documents" or "Downloads".
    pub folder: Option<&'static str>,
    /// Whether a helper can reach the app.
    pub listening: bool,
    pub connected: Vec<ConnectedDto>,
}

fn programs(places: &Places) -> Vec<ProgramDto> {
    let all = Browser::ALL.into_iter();
    all.filter(|b| b.together().next() == Some(*b))
        .filter_map(|b| {
            let state = places.state(b);
            let that_are = |how| -> Vec<_> {
                let all = b.together().filter(|b| places.installed(*b) == how);
                all.map(Browser::name).collect()
            };
            let (here, apart) = (that_are(Installed::Yes), that_are(Installed::Apart));
            let only_apart = here.is_empty() && !apart.is_empty();
            let mut names = if only_apart { apart } else { here };
            if names.is_empty() && state != Registered::Off {
                names = b.together().map(Browser::name).collect();
            }
            (!names.is_empty()).then_some(ProgramDto {
                code: b.code(),
                names,
                state: match state {
                    Registered::Off => "off",
                    Registered::On => "on",
                    Registered::Other => "other",
                    Registered::Denied => "denied",
                },
                apart: only_apart,
            })
        })
        .collect()
}

/// `browsers()`: the browsers on this computer and the connected ones.
#[tauri::command]
pub async fn browsers(
    state: State<'_, AppState>,
    connector: State<'_, Connector>,
    webview: Webview,
) -> Res<BrowsersDto> {
    state.record("browsers", &webview);
    let (gate, listening) = (state.gate.clone(), connector.is_listening());
    blocking(move || {
        let connected = gate.browsers()?.into_iter().map(|b| ConnectedDto {
            id: b.id,
            program: b.program.name,
            paired_at: b.paired_at,
            last_used: b.last_used,
            lifted_until: b.lifted_until,
        });
        let places = Places::here();
        let (helper, folder) = match places.as_ref().map(|p| (p, p.location())) {
            None => ("unsupported", None),
            Some((_, Location::Temporary)) => ("temporary", None),
            Some((p, _)) if !p.has_helper() => ("missing", None),
            Some((_, Location::Asks(folder))) => ("asks", Some(folder)),
            Some((_, Location::Fine)) => ("ready", None),
        };
        Ok(BrowsersDto {
            programs: places.as_ref().map(programs).unwrap_or_default(),
            helper,
            folder,
            listening,
            connected: connected.collect(),
        })
    })
    .await
}

/// `set_browser_enabled(browser, on)`: lets a browser start Arg's helper, or no longer. This writes
/// or deletes one file where that browser looks, on Windows also an entry in the registry, and only
/// the user's switch leads here. `BrowserDenied`: the system keeps Arg out of the browser's folder.
#[tauri::command]
pub async fn set_browser_enabled(
    browser: String,
    on: bool,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("set_browser_enabled", &webview);
    // Whoever sits at a locked Arg decides nothing. So the self-test changes nothing either.
    if !state.gate.is_open() {
        return Err(Error::Locked.into());
    }
    state.gate.note_activity();
    let browser = Browser::from_code(&browser).ok_or_else(bad_input)?;
    let set = blocking(move || {
        let places = Places::here().ok_or(Error::Unsupported)?;
        Ok(places.set(browser, on).map_err(|e| e.kind()))
    });
    set.await?.map_err(|kind| match kind {
        ErrorKind::Unsupported => Error::Unsupported.into(),
        ErrorKind::NotFound => Error::NotFound.into(),
        ErrorKind::PermissionDenied => CmdError::new("BrowserDenied", None),
        _ => Error::Storage.into(),
    })
}

/// `pair_begin()`: a new code, to show. An earlier one ends.
#[tauri::command]
pub async fn pair_begin(
    state: State<'_, AppState>,
    connector: State<'_, Connector>,
    webview: Webview,
) -> Res<String> {
    state.record("pair_begin", &webview);
    state.gate.note_activity();
    Ok(connector.pair_begin()?.as_str().to_string())
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct PairingDto {
    /// "none", "waiting", "asking", "connected" or "ended".
    pub state: &'static str,
    /// While waiting: how long the code still works.
    pub seconds: Option<u64>,
    /// While waiting: how many wrong codes came.
    pub failed: u8,
    /// Which program it is, while asking and once connected.
    pub program: Option<String>,
    /// Why it ended: "time_up", "wrong_codes", "declined", "not_saved" or "interrupted".
    pub reason: Option<&'static str>,
}

impl From<Pairing> for PairingDto {
    fn from(p: Pairing) -> Self {
        let state = |state| Self {
            state,
            ..Self::default()
        };
        match p {
            Pairing::None => state("none"),
            Pairing::Waiting { seconds, failed } => Self {
                seconds: Some(seconds),
                failed,
                ..state("waiting")
            },
            Pairing::Asking { program } => Self {
                program: Some(program),
                ..state("asking")
            },
            Pairing::Connected { program } => Self {
                program: Some(program),
                ..state("connected")
            },
            Pairing::Ended(why) => Self {
                reason: Some(match why {
                    Ended::TimeUp => "time_up",
                    Ended::WrongCodes => "wrong_codes",
                    Ended::Declined => "declined",
                    Ended::NotSaved => "not_saved",
                    Ended::Interrupted => "interrupted",
                }),
                ..state("ended")
            },
        }
    }
}

/// `pair_status()`: where connecting a browser stands.
#[tauri::command]
pub async fn pair_status(
    state: State<'_, AppState>,
    connector: State<'_, Connector>,
    webview: Webview,
) -> Res<PairingDto> {
    state.record("pair_status", &webview);
    Ok(connector.pairing().into())
}

/// `pair_copy_code()`: the code to the clipboard, under its rules, until the code ends.
#[tauri::command]
pub async fn pair_copy_code(
    state: State<'_, AppState>,
    connector: State<'_, Connector>,
    webview: Webview,
) -> Res<()> {
    state.record("pair_copy_code", &webview);
    state.gate.note_activity();
    Ok(connector.pair_copy()?)
}

/// `pair_accept()`: the user's yes to a program that Arg does not know.
#[tauri::command]
pub async fn pair_accept(
    state: State<'_, AppState>,
    connector: State<'_, Connector>,
    webview: Webview,
) -> Res<()> {
    state.record("pair_accept", &webview);
    state.gate.note_activity();
    connector.pair_answer(true);
    Ok(())
}

/// `pair_cancel()`: the user leaves the screen. The code ends, and an open question is answered no.
#[tauri::command]
pub async fn pair_cancel(
    state: State<'_, AppState>,
    connector: State<'_, Connector>,
    webview: Webview,
) -> Res<()> {
    state.record("pair_cancel", &webview);
    connector.pair_end();
    Ok(())
}

/// `disconnect_browser(id)`: ends a connection for good.
#[tauri::command]
pub async fn disconnect_browser(
    id: String,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("disconnect_browser", &webview);
    state.gate.note_activity();
    let gate = state.gate.clone();
    blocking(move || gate.disconnect_browser(&id)).await
}

/// A line of the list of fills.
#[derive(Serialize)]
pub struct FillDto {
    /// The login's title now. Missing if it is deleted.
    pub title: Option<String>,
    /// Missing if that browser is no longer connected.
    pub program: Option<String>,
    /// "filled", "copied", "saved" for a new login, "updated" for a new password, or "address" for
    /// one more address.
    pub what: &'static str,
    pub at: u64,
}

arg_core::redacted_debug!(FillDto);

fn what(r: RequestType) -> &'static str {
    match r {
        RequestType::Copy => "copied",
        RequestType::Save | RequestType::Create => "saved",
        RequestType::Update | RequestType::Renew | RequestType::Settle => "updated",
        RequestType::AddAddress => "address",
        _ => "filled",
    }
}

/// `fills()`: what browsers got and changed, the newest first.
#[tauri::command]
pub async fn fills(state: State<'_, AppState>, webview: Webview) -> Res<Vec<FillDto>> {
    state.record("fills", &webview);
    let gate = state.gate.clone();
    blocking(move || {
        let line = |f: arg_core::FillInfo| FillDto {
            title: f.title,
            program: f.program,
            what: what(f.what),
            at: f.at,
        };
        Ok(gate.fills()?.into_iter().map(line).collect())
    })
    .await
}

/// A browser that a limit stopped, for the question in Arg's window (08 section 3.8, rule 1).
#[derive(Debug, Serialize)]
pub struct LimitDto {
    pub id: String,
    pub program: String,
    /// "logins", "requests" or "changes".
    pub limit: &'static str,
}

impl LimitDto {
    pub fn of(b: BrowserInfo) -> Option<Self> {
        Some(Self {
            limit: match b.reached? {
                Limit::Logins => "logins",
                Limit::Requests => "requests",
                Limit::Changes => "changes",
            },
            id: b.id,
            program: b.program.name,
        })
    }
}

/// `answer_limit(id, more)`: `more` lifts the limits of that browser for an hour, or allows ten more
/// changes if the question was about those. Otherwise they stay, and Arg asks again when one stops
/// the browser again.
#[tauri::command]
pub async fn answer_limit(
    id: String,
    more: bool,
    state: State<'_, AppState>,
    webview: Webview,
) -> Res<()> {
    state.record("answer_limit", &webview);
    state.gate.note_activity();
    let gate = state.gate.clone();
    blocking(move || gate.answer_limit(&id, more)).await
}

/// `quit()`: ends Arg, which locks it. macOS has this in its menu; elsewhere the window has a
/// button for it.
#[tauri::command]
pub async fn quit(app: AppHandle, state: State<'_, AppState>, webview: Webview) -> Res<()> {
    state.record("quit", &webview);
    if state.mode == Mode::SelfTest {
        return Err(Error::Unsupported.into());
    }
    app.exit(0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page lists a browser that is installed, and one that would start a helper although Arg
    /// does not find the browser: the user must be able to turn that off. Those that share an entry
    /// share a line.
    #[cfg(target_os = "macos")]
    #[test]
    fn browsers_that_are_not_here_are_not_listed() {
        let home = std::env::temp_dir().join(format!("arg-listed-{}", std::process::id()));
        let apps = home.join("Applications");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(home.join("arg-host"), "").unwrap();
        let places = Places::new(home.clone(), home.join("arg-host"), vec![apps.clone()]);
        assert!(programs(&places).is_empty());
        places.set(Browser::Edge, true).unwrap();
        std::fs::create_dir_all(places.file(Browser::Chrome).parent().unwrap()).unwrap();
        std::fs::write(places.file(Browser::Chrome), "{}").unwrap();
        let listed = || -> Vec<_> {
            let all = programs(&places).into_iter();
            all.map(|p| (p.code, p.names.join(", "), p.state)).collect()
        };
        assert_eq!(
            listed(),
            [
                ("chrome", "Google Chrome, Brave".into(), "other"),
                ("edge", "Microsoft Edge".into(), "on")
            ]
        );
        std::fs::create_dir(apps.join("Brave Browser.app")).unwrap();
        assert_eq!(listed()[0], ("chrome", "Brave".into(), "other"));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn a_pairing_tells_the_page_what_it_needs() {
        let json = |p: Pairing| serde_json::to_value(PairingDto::from(p)).unwrap();
        let waiting = Pairing::Waiting {
            seconds: 90,
            failed: 1,
        };
        assert_eq!(
            json(waiting),
            serde_json::json!({"state": "waiting", "seconds": 90, "failed": 1, "program": null, "reason": null})
        );
        let asking = Pairing::Asking {
            program: "x, not signed".into(),
        };
        assert_eq!(json(asking)["program"], "x, not signed");
        let ended = json(Pairing::Ended(Ended::WrongCodes));
        assert_eq!(
            (&ended["state"], &ended["reason"]),
            (&"ended".into(), &"wrong_codes".into())
        );
    }
}

//! Connecting a browser: the one-time code, and what Arg's window shows meanwhile (08 section
//! 3.4).

use std::time::Duration;

use arg_channel::app::{CODE_TIME, CODE_TRIES, CodeSlot};
use arg_core::{Error, Gate};
use zeroize::Zeroizing;

use crate::Os;

/// Where the pairing stands, for Arg's window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pairing {
    /// No code was made since the screen opened.
    None,
    /// A code waits for a browser.
    Waiting {
        /// For how many more seconds, rounded up.
        seconds: u64,
        /// Wrong codes so far.
        failed: u8,
    },
    /// The code was right, but Arg does not know the program. Name it and ask the user.
    Asking {
        /// What is known of it.
        program: String,
    },
    /// The browser is connected.
    Connected {
        /// Which program it is.
        program: String,
    },
    /// The code has ended, and no browser is connected.
    Ended(Ended),
}

/// Why a code ended without a browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// Two minutes have passed.
    TimeUp,
    /// Five wrong codes: "Something tried to connect with a wrong code" (08 section 3.4, rule 2).
    WrongCodes,
    /// The user said no, or nothing.
    Declined,
    /// Arg could not store the pairing. There may be 32 already.
    NotSaved,
    /// The browser went away before the end.
    Interrupted,
}

/// A code and the unlock that it belongs to.
struct Code {
    slot: CodeSlot,
    made: Duration,
    opening: u64,
    /// Its copy on the clipboard.
    copy: Option<u64>,
}

/// An open question.
struct Question {
    answer: Option<bool>,
}

#[derive(Default)]
enum Stage {
    #[default]
    None,
    Code,
    Asking(String, Question),
    Connected(String),
    Ended(Ended),
}

/// The one pairing that can be under way.
#[derive(Default)]
pub(crate) struct State {
    code: Option<Code>,
    stage: Stage,
    /// Rises with every code. A connection that asks the user keeps the number and goes by it, so
    /// that no answer reaches another one.
    round: u64,
}

impl State {
    pub fn begin(
        &mut self,
        gate: &Gate,
        opening: u64,
        now: Duration,
    ) -> Result<Zeroizing<String>, Error> {
        self.leave(gate);
        let mut slot = CodeSlot::new(&mut Os, now).map_err(|_| Error::Internal)?;
        let text = slot.code(now).ok_or(Error::Internal)?.text();
        self.code = Some(Code {
            slot,
            made: now,
            opening,
            copy: None,
        });
        self.stage = Stage::Code;
        Ok(text)
    }

    pub fn copy(&mut self, gate: &Gate, now: Duration) -> Result<(), Error> {
        let code = self.code.as_mut().ok_or(Error::WrongState)?;
        let text = code.slot.code(now).ok_or(Error::WrongState)?.text();
        code.copy = Some(gate.copy(&text)?);
        Ok(())
    }

    /// The user's screen closes, or a new code replaces this one.
    pub fn leave(&mut self, gate: &Gate) {
        self.drop_code(gate);
        self.stage = Stage::None;
        self.round += 1;
    }

    fn drop_code(&mut self, gate: &Gate) {
        if let Some(copy) = self.code.take().and_then(|c| c.copy) {
            gate.clear_copy(copy);
        }
    }

    /// Ends what a lock or the time has ended.
    pub fn settle(&mut self, gate: &Gate, now: Duration) {
        let Some(code) = &mut self.code else {
            return;
        };
        if gate.opening() != Some(code.opening) {
            return self.leave(gate);
        }
        if code.slot.code(now).is_some() {
            return;
        }
        let failed = code.slot.failed_tries();
        self.drop_code(gate);
        // A code that was used has moved the stage on.
        if matches!(self.stage, Stage::Code) {
            self.stage = Stage::Ended(if failed >= CODE_TRIES {
                Ended::WrongCodes
            } else {
                Ended::TimeUp
            });
        }
    }

    /// The code for a connection, unless a lock came after it was made.
    pub fn slot(&mut self, opening: Option<u64>) -> Option<&mut CodeSlot> {
        let code = self.code.as_mut()?;
        (opening == Some(code.opening)).then_some(&mut code.slot)
    }

    pub fn shown(&self, now: Duration) -> Pairing {
        match (&self.stage, &self.code) {
            (Stage::Code, Some(code)) => Pairing::Waiting {
                seconds: (code.made + CODE_TIME)
                    .saturating_sub(now)
                    .as_millis()
                    .div_ceil(1000) as u64,
                failed: code.slot.failed_tries(),
            },
            (Stage::None | Stage::Code, _) => Pairing::None,
            (Stage::Asking(program, _), _) => Pairing::Asking {
                program: program.clone(),
            },
            (Stage::Connected(program), _) => Pairing::Connected {
                program: program.clone(),
            },
            (Stage::Ended(why), _) => Pairing::Ended(*why),
        }
    }

    // For the connection that used the code.

    /// Asks the user about `program`. Returns the question's number.
    pub fn ask(&mut self, program: &str) -> u64 {
        self.stage = Stage::Asking(program.into(), Question { answer: None });
        self.round
    }

    pub fn answer(&mut self, allow: bool) {
        if let Stage::Asking(_, question) = &mut self.stage {
            question.answer.get_or_insert(allow);
        }
    }

    /// The user's answer to question `round`, or `None` while they think. A question that is no
    /// longer on the screen is answered no.
    pub fn answered(&self, round: u64) -> Option<bool> {
        match &self.stage {
            Stage::Asking(_, question) if self.round == round => question.answer,
            _ => Some(false),
        }
    }

    /// The pairing of `round` is stored.
    pub fn connected(&mut self, round: u64, program: &str) {
        if self.round == round {
            self.stage = Stage::Connected(program.into());
        }
    }

    /// The question `round`, or the pairing that it was about, ended without a browser.
    pub fn failed(&mut self, round: u64, why: Ended) {
        if self.round == round && matches!(self.stage, Stage::Asking(..) | Stage::Code) {
            self.stage = Stage::Ended(why);
        }
    }

    pub fn round(&self) -> u64 {
        self.round
    }
}

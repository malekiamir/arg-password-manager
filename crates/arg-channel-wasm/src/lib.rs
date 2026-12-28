//! The extension's end of the encrypted channel, as a WebAssembly module
//! (docs/spec/08-extension.md, docs/DECISIONS.md M3-26). Everything but the calling convention is
//! in `arg-channel`.
//!
//! **One instance is one port.** The extension makes an instance for each connection. When the
//! connection ends, it fills the instance's whole memory with zeros and drops it, which also
//! wipes what `snow` leaves behind (08 section 3.11).
//!
//! **Calling.** Write the input to the address that `arg_input` returns, call, then read
//! `arg_output_len` bytes at `arg_output`. A call can move the memory, so its `buffer` must be
//! taken anew afterwards. Texts are UTF-8. A result below zero is an error (`error_code`), and the
//! port is then closed.
//!
//! | Call | Input | Result | Output |
//! |---|---|---|---|
//! | `arg_code` | what the user typed | 0 for a pairing code, 1 for a Recovery Kit | |
//! | `arg_pair(n)` | the extension's id (`n` bytes), then the code | 0 | the frame to send |
//! | `arg_connect(n)` | the extension's id (`n` bytes), then the record | 0 | the frame to send |
//! | `arg_show` | | 0 | the frame to send |
//! | `arg_request` | `Encode(Request)` | 0 | the frame to send |
//! | `arg_receive` | a frame from the app | an event (`receive`) | what the event carries |
//! | `arg_check(kind)` | the encoding of a frame (1), `HostHello` (2), request (3) or answer (4) | 0 | |
//!
//! The only import is `env.arg_random(address, length)`, which fills that part of the memory from
//! `crypto.getRandomValues` and returns 0.

#![cfg(target_arch = "wasm32")]
// Two things need it: the import, and exporting functions under fixed names. No address from
// outside is ever read or written here.
#![allow(unsafe_code)]

use std::cell::RefCell;

use arg_channel::code::{PairingCode, is_recovery_kit};
use arg_channel::extension::{Event, Port, Record};
use arg_channel::{Error, Random};
use arg_proto::extension::{Answer, FRAME_MAX, Frame, HostHello, Request, to_secret_bytes};
use arg_proto::{Decode, Encode, Error as Spec};
use zeroize::Zeroizing;

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn arg_random(out: *mut u8, len: usize) -> i32;
}

struct Browser;

impl Random for Browser {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        // SAFETY: address and length are those of `out`, which stays borrowed during the call,
        // and the extension writes nowhere else.
        match unsafe { arg_random(out.as_mut_ptr(), out.len()) } {
            0 => Ok(()),
            _ => Err(Error::Random),
        }
    }
}

type Buffer = Zeroizing<Vec<u8>>;

#[derive(Default)]
struct Module {
    port: Option<Port>,
    input: Buffer,
    output: Buffer,
}

thread_local! {
    static MODULE: RefCell<Module> = RefCell::default();
}

/// The numbers that the extension's own table names.
fn error_code(e: Error) -> i32 {
    match e {
        Error::Protocol(Spec::Malformed) => -1,
        Error::Protocol(Spec::CodeChecksumFailed) => -2,
        Error::Protocol(Spec::UnsupportedVersion) => -3,
        Error::Protocol(Spec::HandshakeFailed) => -4,
        Error::Protocol(Spec::UnexpectedFrame) => -5,
        Error::Protocol(Spec::DecryptFailed) => -6,
        Error::Random => -7,
        Error::WrongState => -8,
        Error::Protocol(_) => -9,
    }
}

/// Wipes the last output, runs `f` on the input, wipes that and keeps the new output. An error
/// closes the port.
fn call(f: impl FnOnce(&mut Option<Port>, &[u8]) -> Result<(i32, Buffer), Error>) -> i32 {
    MODULE.with_borrow_mut(|m| {
        let input = core::mem::take(&mut m.input);
        m.output = Buffer::default();
        match f(&mut m.port, &input) {
            Ok((result, output)) => {
                m.output = output;
                result
            }
            Err(e) => {
                m.port = None;
                error_code(e)
            }
        }
    })
}

fn text(bytes: &[u8]) -> Result<&str, Error> {
    core::str::from_utf8(bytes).map_err(|_| Spec::Malformed.into())
}

fn split(input: &[u8], id_len: usize) -> Result<(&str, &[u8]), Error> {
    let (id, rest) = input.split_at_checked(id_len).ok_or(Spec::Malformed)?;
    Ok((text(id)?, rest))
}

fn start(port: &mut Option<Port>, (new, frame): (Port, Vec<u8>)) -> (i32, Buffer) {
    *port = Some(new);
    (0, frame.into())
}

/// Makes room for `len` bytes of input and returns its address, or 0 if `len` is above the
/// longest frame.
#[unsafe(no_mangle)]
pub extern "C" fn arg_input(len: usize) -> *mut u8 {
    MODULE.with_borrow_mut(|m| {
        m.input = Buffer::default();
        if len > FRAME_MAX {
            return core::ptr::null_mut();
        }
        m.input.resize(len, 0);
        m.input.as_mut_ptr()
    })
}

/// The address of the last call's output. It stays until the next call.
#[unsafe(no_mangle)]
pub extern "C" fn arg_output() -> *const u8 {
    MODULE.with_borrow(|m| m.output.as_ptr())
}

/// The length of the last call's output.
#[unsafe(no_mangle)]
pub extern "C" fn arg_output_len() -> usize {
    MODULE.with_borrow(|m| m.output.len())
}

/// Reads what the user typed.
#[unsafe(no_mangle)]
pub extern "C" fn arg_code() -> i32 {
    call(|_, input| {
        let typed = text(input)?;
        if is_recovery_kit(typed) {
            return Ok((1, Buffer::default()));
        }
        PairingCode::parse(typed).map(|_| (0, Buffer::default()))
    })
}

/// Starts a pairing.
#[unsafe(no_mangle)]
pub extern "C" fn arg_pair(id_len: usize) -> i32 {
    call(|port, input| {
        let (id, typed) = split(input, id_len)?;
        let code = PairingCode::parse(text(typed)?)?;
        Port::pair(id, &code, &mut Browser).map(|new| start(port, new))
    })
}

/// Starts a session.
#[unsafe(no_mangle)]
pub extern "C" fn arg_connect(id_len: usize) -> i32 {
    call(|port, input| {
        let (id, record) = split(input, id_len)?;
        let record = Record::from_bytes(record)?;
        Port::connect(id, &record, &mut Browser).map(|new| start(port, new))
    })
}

/// Asks for Arg's window.
#[unsafe(no_mangle)]
pub extern "C" fn arg_show() -> i32 {
    call(|port, _| Ok(start(port, Port::show())))
}

/// Encrypts a request.
#[unsafe(no_mangle)]
pub extern "C" fn arg_request() -> i32 {
    call(|port, input| {
        let request = Request::from_bytes(input)?;
        let frame = port.as_mut().ok_or(Error::WrongState)?.request(&request)?;
        Ok((0, frame.into()))
    })
}

/// Reads a frame from the app.
#[unsafe(no_mangle)]
pub extern "C" fn arg_receive() -> i32 {
    call(|port, input| {
        let event = port.as_mut().ok_or(Error::WrongState)?.receive(input)?;
        Ok(receive(event))
    })
}

/// An event's number, and what it carries.
fn receive(event: Event) -> (i32, Buffer) {
    match event {
        // Pairing message 3, to send.
        Event::Send(frame) => (1, frame.into()),
        // The record, to store.
        Event::Paired(record) => (2, record.to_bytes()),
        // The outcome.
        Event::NotPaired(problem) => (3, problem.to_bytes().into()),
        Event::Ready => (4, Buffer::default()),
        // `Encode(Answer)`.
        Event::Answer(answer) => (5, to_secret_bytes(&answer)),
        Event::Shown => (6, Buffer::default()),
        // The reason.
        Event::Refused(reason) => (7, reason.to_bytes().into()),
    }
}

/// Decodes one structure: this module's part of the vectors for 08 sections 2.3 to 2.7.
#[unsafe(no_mangle)]
pub extern "C" fn arg_check(kind: u32) -> i32 {
    call(|_, input| {
        match kind {
            1 => Frame::from_bytes(input).map(drop),
            2 => HostHello::from_bytes(input).map(drop),
            3 => Request::from_bytes(input).map(drop),
            4 => Answer::from_bytes(input).map(drop),
            _ => Err(Spec::UnknownType),
        }?;
        Ok((0, Buffer::default()))
    })
}

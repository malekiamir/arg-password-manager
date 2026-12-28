//! A browser with Arg's extension, without the browser: it starts the real `arg-host`, and speaks as
//! the extension does. Shared by connect.rs and lock_scan.rs.

#![allow(dead_code)] // Each of them uses a part.

use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arg_channel::Random;
use arg_channel::code::PairingCode;
use arg_channel::extension::{Event, Port, Record};
use arg_host::{ids, native};
use arg_platform::local::Caller;
use arg_proto::extension::{
    Answer, Done, Field, Frame, LoginRef, Origin, PageAddress, Reason, Request,
};
use arg_proto::{Decode, Set};

/// The operating system's generator.
pub struct Os;

impl Random for Os {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), arg_channel::Error> {
        arg_crypto::random::fill(out).map_err(|_| arg_channel::Error::Random)
    }
}

/// A browser that Arg knows by its signature.
pub fn known() -> Option<Caller> {
    Some(Caller {
        name: "Google Chrome, signed by Google LLC".into(),
        identity: "signed:EQHXZ8M8AV/com.google.Chrome".into(),
        known: true,
    })
}

/// A test's port was still open after 15 seconds.
static OVERDUE: AtomicBool = AtomicBool::new(false);

/// One port of the extension: the browser's side of the helper's standard input and output.
pub struct Browser {
    helper: Arc<Mutex<Child>>,
    to: Option<ChildStdin>,
    from: ChildStdout,
}

impl Drop for Browser {
    fn drop(&mut self) {
        let mut helper = self.helper.lock().unwrap();
        let _ = helper.kill();
        let _ = helper.wait();
    }
}

impl Browser {
    pub fn start(socket: &Path, origin: &str) -> Self {
        let mut helper = Command::new(env!("CARGO_BIN_EXE_arg-host"))
            .arg(origin)
            .env("ARG_HOST_SOCKET", socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (to, from) = (helper.stdin.take(), helper.stdout.take().unwrap());
        let helper = Arc::new(Mutex::new(helper));
        // Where Arg should have closed the port and does not, the test fails instead of waiting.
        let watched = Arc::downgrade(&helper);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(15));
            if let Some(helper) = watched.upgrade() {
                OVERDUE.store(true, Ordering::SeqCst);
                let _ = helper.lock().unwrap().kill();
            }
        });
        Self { helper, to, from }
    }

    pub fn send(&mut self, frame: &[u8]) {
        native::write(self.to.as_mut().unwrap(), frame).unwrap();
    }

    /// The next frame, or `None` when the port closes.
    pub fn next(&mut self) -> Option<Vec<u8>> {
        let frame = native::read(&mut self.from).ok();
        assert!(!OVERDUE.load(Ordering::SeqCst), "a port stayed open");
        frame
    }

    pub fn refused(&mut self) -> Reason {
        let frame = Frame::from_bytes(&self.next().expect("an answer")).unwrap();
        assert!(self.next().is_none(), "closed after a refusal");
        match frame {
            Frame::Refused(r) => r,
            f => panic!("{f:?}"),
        }
    }

    /// Pairs up to the app's last answer.
    pub fn pair(&mut self, code: &PairingCode) -> Event {
        let (mut port, first) = Port::pair(ids::DEV_CHROMIUM, code, &mut Os).unwrap();
        self.send(&first);
        let Event::Send(third) = port.receive(&self.next().unwrap()).unwrap() else {
            panic!("no message 3");
        };
        self.send(&third);
        port.receive(&self.next().unwrap()).unwrap()
    }

    pub fn connect(mut self, record: &Record) -> Session {
        let (mut port, first) = Port::connect(ids::DEV_CHROMIUM, record, &mut Os).unwrap();
        self.send(&first);
        let event = port.receive(&self.next().expect("an answer")).unwrap();
        assert!(matches!(event, Event::Ready));
        Session(self, port)
    }

    pub fn try_to_connect(mut self, record: &Record) -> Reason {
        let (_, first) = Port::connect(ids::DEV_CHROMIUM, record, &mut Os).unwrap();
        self.send(&first);
        self.refused()
    }
}

pub struct Session(pub Browser, pub Port);

impl Session {
    /// `None` if the port closes instead of answering.
    pub fn try_ask(&mut self, request: &Request) -> Option<Answer> {
        let frame = self.1.request(request).unwrap();
        self.0.send(&frame);
        match self.1.receive(&self.0.next()?).unwrap() {
            Event::Answer(a) => Some(a),
            _ => panic!("no answer"),
        }
    }

    pub fn ask(&mut self, request: &Request) -> Answer {
        self.try_ask(request).expect("an answer")
    }

    pub fn login(&mut self, page: &str) -> LoginRef {
        match self.ask(&Request::Match { address: at(page) }) {
            Answer::Done(Done::Match(m)) => m.matching()[0].login,
            a => panic!("{a:?}"),
        }
    }

    pub fn password(&mut self, page: &str, login: LoginRef) -> String {
        match self.ask(&fill(page, login)) {
            Answer::Done(Done::Fill(v)) => v[0].value.as_str().into(),
            a => panic!("{a:?}"),
        }
    }
}

pub fn at(page: &str) -> PageAddress {
    PageAddress::new(Origin::new(page.into()).unwrap(), None).unwrap()
}

fn fill(page: &str, login: LoginRef) -> Request {
    Request::Fill {
        address: at(page),
        login,
        fields: Set::new(vec![Field::Password]).unwrap(),
    }
}

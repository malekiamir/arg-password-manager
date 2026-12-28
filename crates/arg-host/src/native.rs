//! Native messages, as browsers exchange them with a helper: a 32-bit length in the computer's
//! byte order, then JSON. Arg's hold one frame each, in Base64 (08 section 3.1, item 1).

use std::io::{self, Read, Write};

use arg_proto::extension::NATIVE_MESSAGE_MAX;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

fn malformed() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// The frame in a message's JSON: an object with exactly one member, `frame`.
pub fn decode(json: &[u8]) -> io::Result<Vec<u8>> {
    let message: Value = serde_json::from_slice(json).map_err(|_| malformed())?;
    let text = message
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("frame")?.as_str())
        .ok_or_else(malformed)?;
    STANDARD.decode(text).map_err(|_| malformed())
}

/// The JSON for a frame. Base64 needs no escapes in it.
pub fn encode(frame: &[u8]) -> Vec<u8> {
    format!("{{\"frame\":\"{}\"}}", STANDARD.encode(frame)).into_bytes()
}

/// Reads a message and returns its frame. The announced length is checked before anything is
/// allocated for it.
pub fn read(from: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_ne_bytes(length) as usize;
    if length > NATIVE_MESSAGE_MAX {
        return Err(malformed());
    }
    let mut json = vec![0; length];
    from.read_exact(&mut json)?;
    decode(&json)
}

/// Writes a frame as one message.
pub fn write(to: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    let json = encode(frame);
    let mut message = Vec::with_capacity(4 + json.len());
    message.extend((json.len() as u32).to_ne_bytes());
    message.extend(json);
    to.write_all(&message)?;
    to.flush()
}

#[cfg(test)]
mod tests {
    use arg_proto::extension::FRAME_MAX;

    use super::*;

    #[test]
    fn a_frame_there_and_back() {
        for n in [0, 1, 2, 3, 4, 100, FRAME_MAX] {
            let frame: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
            let mut wire = Vec::new();
            write(&mut wire, &frame).unwrap();
            write(&mut wire, b"next").unwrap();
            assert!(n < FRAME_MAX || wire.len() == 4 + NATIVE_MESSAGE_MAX + 4 + 20);
            let mut from = &wire[..];
            assert_eq!(read(&mut from).unwrap(), frame);
            assert_eq!(read(&mut from).unwrap(), b"next");
            assert!(read(&mut from).is_err(), "the end");
        }
        assert_eq!(encode(&[0, 1]), br#"{"frame":"AAE="}"#);
    }

    #[test]
    fn what_is_no_message() {
        assert_eq!(decode(br#" { "frame" : "\u0041AE=" } "#).unwrap(), [0, 1]);
        for json in [
            "",
            "{}",
            "[]",
            "null",
            r#""AAE=""#,
            r#"{"frame":1}"#,
            r#"{"frame":null}"#,
            r#"{"Frame":"AAE="}"#,
            r#"{"frame":"AAE=","more":1}"#,
            r#"{"frame":"AAE="} {}"#,
            // Without padding, with spare bits, in the other alphabet, with a line break.
            r#"{"frame":"AAE"}"#,
            r#"{"frame":"AAF="}"#,
            r#"{"frame":"_-E="}"#,
            r#"{"frame":"AA\nE="}"#,
            r#"{"frame":"AAE="#,
        ] {
            assert!(decode(json.as_bytes()).is_err(), "{json}");
        }
        // A length above the limit is refused before the message itself is read.
        let mut long: &[u8] = &(NATIVE_MESSAGE_MAX as u32 + 1).to_ne_bytes();
        assert_eq!(
            read(&mut long).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let mut short: &[u8] = &[16, 0, 0, 0, b'{'];
        assert!(read(&mut short).is_err());
    }
}

//! Frames between the helper and the app: a 32-bit length, most significant byte first, then the
//! bytes (08 section 3.1, item 2).

use std::io::{self, ErrorKind, Read, Write};

/// Writes `bytes` with their length in front, in one piece.
pub fn write(to: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let length = u32::try_from(bytes.len()).map_err(|_| ErrorKind::InvalidInput)?;
    let mut out = Vec::with_capacity(4 + bytes.len());
    out.extend(length.to_be_bytes());
    out.extend(bytes);
    to.write_all(&out)?;
    to.flush()
}

/// Reads frames from a connection whose reads may time out, and keeps what has arrived until the
/// rest does.
#[derive(Default)]
pub struct Reader {
    /// The length's bytes, and then the frame's.
    buffer: Vec<u8>,
    have: usize,
    in_frame: bool,
}

impl Reader {
    /// Reads on. `None` if the next frame is not complete after a read that timed out or brought
    /// only a part, so that the caller can look at other things in between. Fails with
    /// `UnexpectedEof` when the other side has closed, and with `InvalidData` for a length above
    /// `max`, before anything is allocated for it.
    pub fn read(&mut self, from: &mut impl Read, max: usize) -> io::Result<Option<Vec<u8>>> {
        loop {
            if !self.in_frame {
                self.buffer.resize(4, 0);
            }
            if self.have < self.buffer.len() {
                match from.read(&mut self.buffer[self.have..]) {
                    Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                    Ok(n) => self.have += n,
                    Err(e) => match e.kind() {
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted => {}
                        _ => return Err(e),
                    },
                }
                if self.have < self.buffer.len() {
                    return Ok(None);
                }
            }
            self.have = 0;
            if self.in_frame {
                self.in_frame = false;
                return Ok(Some(std::mem::take(&mut self.buffer)));
            }
            let length = self.buffer.iter().fold(0, |n, b| n << 8 | usize::from(*b));
            if length > max {
                return Err(ErrorKind::InvalidData.into());
            }
            self.in_frame = true;
            self.buffer = vec![0; length];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives its pieces one at a time, with a timeout after each.
    struct Slow(Vec<Vec<u8>>, bool);

    impl Read for Slow {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1 = !self.1;
            if self.1 {
                return Err(ErrorKind::WouldBlock.into());
            }
            let Some(piece) = self.0.first_mut() else {
                return Ok(0);
            };
            let n = piece.len().min(buf.len());
            buf[..n].copy_from_slice(&piece[..n]);
            piece.drain(..n);
            if piece.is_empty() {
                self.0.remove(0);
            }
            Ok(n)
        }
    }

    #[test]
    fn frames_arrive_in_pieces() {
        let mut wire = Vec::new();
        for frame in [&b"hello"[..], b"", &[7; 300]] {
            write(&mut wire, frame).unwrap();
        }
        for size in [1, 2, 3, 5, 1000] {
            let mut from = Slow(wire.chunks(size).map(<[u8]>::to_vec).collect(), false);
            let mut reader = Reader::default();
            let mut next = || loop {
                match reader.read(&mut from, 300) {
                    Ok(None) => {}
                    r => return r.map(Option::unwrap).map_err(|e| e.kind()),
                }
            };
            assert_eq!(next().unwrap(), b"hello");
            assert_eq!(next().unwrap(), b"");
            assert_eq!(next().unwrap(), [7; 300]);
            assert_eq!(next(), Err(ErrorKind::UnexpectedEof));
        }
    }

    #[test]
    fn a_length_above_the_limit_is_refused() {
        let mut wire = Vec::new();
        write(&mut wire, &[0; 10]).unwrap();
        let e = Reader::default().read(&mut &wire[..], 9).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidData);
        let e = Reader::default().read(&mut &[255u8; 8][..], usize::MAX >> 40);
        assert_eq!(e.unwrap_err().kind(), ErrorKind::InvalidData);
    }
}

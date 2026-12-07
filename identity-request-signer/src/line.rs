//! One-line reader shared by the socket and the coming `sign` command.

use std::io::BufRead;

/// Reads one request line: at most `max_line_bytes + 1` bytes, up to and including
/// the first `\n`, or up to EOF when there is no newline. `before_read` runs before
/// every `fill_buf` (the socket sets its remaining deadline there; stdin passes a no-op).
///
/// Outer `Err`: an I/O error other than WouldBlock/TimedOut, or `before_read`'s error.
/// Inner `Err(SignerError::ReadTimeout)`: a read failed with WouldBlock or TimedOut.
/// Inner `Err(SignerError::LineTooLong)`: the bytes read (newline included) exceed `max_line_bytes`.
/// Inner `Ok(bytes)`: the line, with its newline when it had one.
///
/// Only the bytes used are consumed from `reader`; bytes after the newline stay in
/// it (pass `&mut reader` to keep using it afterwards).
pub fn read_request_line<R: std::io::BufRead>(
    reader: R,
    max_line_bytes: usize,
    mut before_read: impl FnMut() -> std::io::Result<()>,
) -> std::io::Result<Result<Vec<u8>, crate::error::SignerError>> {
    let mut capped = reader.take((max_line_bytes + 1) as u64);
    let mut line = Vec::new();
    let mut timed_out = false;
    loop {
        before_read()?;
        match capped.fill_buf() {
            Ok([]) => break,
            Ok(available) => {
                if let Some(newline) = available.iter().position(|b| *b == b'\n') {
                    line.extend_from_slice(&available[..=newline]);
                    capped.consume(newline + 1);
                    break;
                }
                line.extend_from_slice(available);
                let len = available.len();
                capped.consume(len);
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                timed_out = true;
                break;
            }
            Err(e) => return Err(e),
        }
    }
    if timed_out {
        Ok(Err(crate::error::SignerError::ReadTimeout))
    } else if line.len() > max_line_bytes {
        Ok(Err(crate::error::SignerError::LineTooLong))
    } else {
        Ok(Ok(line))
    }
}

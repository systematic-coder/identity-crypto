use std::io::{BufReader, Cursor, Read};

use identity_request_signer::{read_request_line, SignerError};

#[test]
fn a_line_ends_at_the_first_newline() {
    let mut c = Cursor::new(b"{\"op\":\"info\"}\nmore".to_vec());
    let got = read_request_line(&mut c, 64, || Ok(())).unwrap().unwrap();
    assert_eq!(got, b"{\"op\":\"info\"}\n".to_vec());
    let mut rest = Vec::new();
    c.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"more");
}

#[test]
fn eof_without_a_newline_returns_what_was_read() {
    let got = read_request_line(&mut Cursor::new(b"abc".to_vec()), 64, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(got, b"abc".to_vec());

    let got = read_request_line(&mut Cursor::new(b"".to_vec()), 64, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(got, b"".to_vec());
}

#[test]
fn the_cap_counts_the_newline() {
    let got = read_request_line(&mut Cursor::new(b"12345678".to_vec()), 8, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), 8);

    let got = read_request_line(&mut Cursor::new(b"1234567\n".to_vec()), 8, || Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(got, b"1234567\n".to_vec());

    let err = read_request_line(&mut Cursor::new(b"12345678\n".to_vec()), 8, || Ok(()))
        .unwrap()
        .unwrap_err();
    assert!(matches!(err, SignerError::LineTooLong));

    let err = read_request_line(&mut Cursor::new(b"123456789".to_vec()), 8, || Ok(()))
        .unwrap()
        .unwrap_err();
    assert!(matches!(err, SignerError::LineTooLong));
}

struct Fails(std::io::ErrorKind);

impl Read for Fails {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(self.0.into())
    }
}

#[test]
fn a_timed_out_read_is_read_timeout() {
    for kind in [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut] {
        let got = read_request_line(BufReader::new(Fails(kind)), 64, || Ok(()));
        match got {
            Ok(Err(e)) => assert!(matches!(e, SignerError::ReadTimeout)),
            other => panic!("expected inner ReadTimeout, got {other:?}"),
        }
    }

    let err = read_request_line(BufReader::new(Fails(std::io::ErrorKind::Other)), 64, || {
        Ok(())
    })
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Other);
}

#[test]
fn before_read_runs_before_every_fill_and_its_error_stops_the_read() {
    let mut count = 0;
    let got = read_request_line(
        BufReader::with_capacity(2, Cursor::new(b"abcd\n".to_vec())),
        64,
        || {
            count += 1;
            Ok(())
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(got, b"abcd\n".to_vec());
    assert_eq!(count, 3);

    let got = read_request_line(
        BufReader::with_capacity(2, Cursor::new(b"abcd\n".to_vec())),
        64,
        || Err(std::io::Error::other("deadline")),
    );
    let err = got.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Other);
}

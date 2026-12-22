// Private one-shot HTTP/1.0 exchange. No persistent connections, proxy or remote bind.
use scruple_payjoin::Result;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};
const LIMIT: usize = 16384;
pub fn send(s: &mut TcpStream, line: &str, data: &impl serde::Serialize) -> Result<()> {
    send_until(s, line, data, Instant::now() + Duration::from_secs(5))
}
pub fn send_until(
    s: &mut TcpStream,
    line: &str,
    data: &impl serde::Serialize,
    deadline: Instant,
) -> Result<()> {
    let b = serde_json::to_vec(data).map_err(|e| e.to_string())?;
    if b.len() + line.len() + 100 > LIMIT {
        return Err("oversize".into());
    }
    let mut frame = format!(
        "{line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        b.len()
    )
    .into_bytes();
    frame.extend(b);
    s.set_nonblocking(true)
        .map_err(|e| format!("write mode: {e}"))?;
    let end = deadline.min(Instant::now() + Duration::from_secs(5));
    let mut pos = 0;
    while pos < frame.len() {
        if Instant::now() >= end {
            return Err("write expired".into());
        }
        match s.write(&frame[pos..]) {
            Ok(0) => return Err("closed while sending".into()),
            Ok(n) => pos += n,
            Err(e) if retry(&e) => continue,
            Err(e) => return Err(format!("write: {e}")),
        }
    }
    Ok(())
}
fn retry(e: &std::io::Error) -> bool {
    match e.kind() {
        std::io::ErrorKind::Interrupted => true,
        std::io::ErrorKind::WouldBlock => {
            std::thread::sleep(Duration::from_millis(2));
            true
        }
        _ => false,
    }
}
fn frame_size(b: &[u8], line: &str) -> Result<Option<usize>> {
    let Some(i) = b.windows(4).position(|v| v == b"\r\n\r\n") else {
        if b.len() > 512 {
            return Err("header too long".into());
        }
        return Ok(None);
    };
    let h = std::str::from_utf8(&b[..i]).map_err(|_| "header encoding")?;
    let prefix = format!("{line}\r\nContent-Type: application/json\r\nContent-Length: ");
    let len = h
        .strip_prefix(&prefix)
        .ok_or("unexpected request or headers")?;
    let n = len.parse::<usize>().map_err(|_| "bad length")?;
    if n == 0 || len != n.to_string() || n > LIMIT - i - 4 {
        return Err("invalid frame length".into());
    }
    Ok(Some(i + 4 + n))
}
fn parse<T: serde::de::DeserializeOwned>(b: &[u8], line: &str) -> Result<T> {
    if b.len() > LIMIT {
        return Err("oversize".into());
    }
    let data = std::str::from_utf8(b).map_err(|_| "encoding")?;
    let (h, body) = data.split_once("\r\n\r\n").ok_or("header")?;
    if h != format!(
        "{line}\r\nContent-Type: application/json\r\nContent-Length: {}",
        body.len()
    ) {
        return Err("invalid framing".into());
    }
    serde_json::from_str(body).map_err(|e| e.to_string())
}
#[cfg(test)]
pub fn read<T: serde::de::DeserializeOwned>(s: &mut TcpStream, line: &str) -> Result<T> {
    read_until(s, line, Instant::now() + Duration::from_secs(90))
}
pub fn read_until<T: serde::de::DeserializeOwned>(
    s: &mut TcpStream,
    line: &str,
    end: Instant,
) -> Result<T> {
    s.set_nonblocking(true)
        .map_err(|e| format!("read mode: {e}"))?;
    let mut b = Vec::new();
    let mut size = None;
    loop {
        if Instant::now() >= end {
            return Err("expired".into());
        }
        let mut buf = [0; 1024];
        let n = match s.read(&mut buf) {
            Ok(0) => return Err("truncated frame".into()),
            Ok(n) => n,
            Err(e) if retry(&e) => continue,
            Err(e) => return Err(format!("read: {e}")),
        };
        if b.len() + n > LIMIT {
            return Err("oversize".into());
        }
        b.extend_from_slice(&buf[..n]);
        if size.is_none() {
            size = frame_size(&b, line)?;
        }
        if let Some(target) = size {
            if b.len() > target {
                return Err("trailing data".into());
            }
            if b.len() == target {
                break;
            }
        }
    }
    parse(&b, line)
}
#[test]
fn truncated_and_expired() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut b, _) = l.accept().unwrap();
    assert!(send_until(&mut b, "x", &1, Instant::now()).is_err());
    assert!(read_until::<u32>(&mut b, "x", Instant::now()).is_err());
    a.write_all(b"x\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n1")
        .unwrap();
    drop(a);
    assert!(read::<u32>(&mut b, "x").is_err());
}
#[test]
fn malformed_http() {
    for b in [
        vec![0; LIMIT + 1],
        vec![255],
        b"POST / HTTP/1.0\r\n\r\n{}".to_vec(),
        b"x\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\n{}".to_vec(),
        b"x\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{".to_vec(),
    ] {
        assert!(parse::<serde_json::Value>(&b, "x").is_err());
    }
}
#[test]
fn inherited_nonblocking_fragmented_request_no_eof() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let mut a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut b, _) = l.accept().unwrap();
    b.set_nonblocking(true).unwrap();
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let value: u64 = read(&mut b, "x").unwrap();
            send(&mut b, "y", &(value + 1)).unwrap();
        });
        for part in [
            "x\r\nContent-Type: application/json\r\n",
            "Content-Length: 4\r\n\r\n50",
            "00",
        ] {
            a.write_all(part.as_bytes()).unwrap();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(read::<u64>(&mut a, "y").unwrap(), 5001);
        worker.join().unwrap();
    });
}
#[test]
fn rejects_oversized_and_ambiguous_length() {
    for len in [
        "18446744073709551615",
        "16384",
        "01",
        "1\r\nContent-Length: 1",
        "0",
    ] {
        let x = format!("x\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n\r\n");
        assert!(frame_size(x.as_bytes(), "x").is_err());
    }
}

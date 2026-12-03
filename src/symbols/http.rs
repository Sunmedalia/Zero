//! Native HTTPS downloads. Every redirect hop stays HTTPS, bodies stream to a caller
//! file under a hard size limit. Cancellation shuts down sockets and joins the worker.
use super::HttpError;
use crate::Job;
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    net::IpAddr,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};
use ureq::tls::{RootCerts, TlsConfig};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CANCEL_POLL: Duration = Duration::from_millis(50);

pub(crate) struct Request<'a> {
    pub url: &'a str,
    pub range: Option<&'a str>,
    pub limit: u64,
    pub timeout: Duration,
    /// Cleared only for official plain-HTTP Ubuntu ddebs URLs (`packages::allow_plain_http`)
    /// and local loopback test servers.
    pub https_only: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Response {
    pub status: u16,
    pub content_range: Option<String>,
}
/// Stream one response into `file`. Each attempt owns its agent so cancelling
/// it interrupts active I/O without affecting other downloads. No worker may
/// retain the file or a connection after this function returns.
/// DNS and pending connects finish within their phase timeouts. On Windows an
/// already blocked Winsock read can also wait for the request timeout.
pub(crate) fn download(request: Request<'_>, file: File, job: &Job) -> Result<Response> {
    job.check()?;
    // System roots first; bundled Mozilla roots support hosts without a CA store.
    // Both verify the chain; cancellation must never trigger the fallback.
    match attempt(&request, RootCerts::PlatformVerifier, &file, job) {
        Err(error) if is_tls_failure(&error) => {
            job.check()?;
            file.set_len(0)?;
            (&file).rewind()?;
            attempt(&request, RootCerts::WebPki, &file, job)
        }
        result => result,
    }
}
fn is_tls_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<ureq::Error>(),
            Some(ureq::Error::Rustls(_) | ureq::Error::Tls(_))
        )
    })
}
fn is_loopback_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((ipv6, tail)) = bracketed.split_once(']') else {
            return false;
        };
        if let Some(port) = tail.strip_prefix(':') {
            if port.parse::<u16>().is_err() {
                return false;
            }
        } else if !tail.is_empty() {
            return false;
        }
        ipv6
    } else if let Some((h, port)) = host_port.split_once(':') {
        if port.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        host_port
    };
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}
fn attempt(request: &Request<'_>, roots: RootCerts, file: &File, job: &Job) -> Result<Response> {
    job.check()?;
    let mut builder = ureq::Agent::config_builder()
        .https_only(request.https_only)
        .http_status_as_error(false)
        // shutdown interrupts established sockets, including TLS/proxy setup.
        // DNS and a TCP connect in progress still need explicit time bounds.
        .timeout_resolve(Some(CONNECT_TIMEOUT))
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(request.timeout))
        .user_agent(concat!("zero/", env!("CARGO_PKG_VERSION")))
        .tls_config(TlsConfig::builder().root_certs(roots).build());
    if is_loopback_url(request.url) {
        // Local loopback endpoints (e.g. unit-test HTTP/HTTPS mock servers) must
        // not be diverted through ambient HTTP(S)_PROXY settings, while remote
        // plain-HTTP pools like http://ddebs.ubuntu.com keep proxy support.
        builder = builder.proxy(None);
    }
    let agent = builder.build().new_agent();
    let worker_agent = agent.clone();
    let worker_job = job.clone();
    let file = file.try_clone()?;
    let (url, range) = (request.url.to_owned(), request.range.map(str::to_owned));
    let (limit, timeout, https_only) = (request.limit, request.timeout, request.https_only);
    let (sender, receiver) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("zero-download".into())
        .spawn(move || {
            let request = Request {
                url: &url,
                range: range.as_deref(),
                limit,
                timeout,
                https_only,
            };
            let _ = sender.send(transfer(&worker_agent, &request, &file, &worker_job));
        })
        .context("无法启动下载线程")?;
    let result = loop {
        if let Err(cancelled) = job.check() {
            break Err(cancelled);
        }
        match receiver.recv_timeout(CANCEL_POLL) {
            Ok(result) => break result,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break Err(anyhow!("下载线程意外退出")),
        }
    };
    // Shut down the sockets and join before exposing completion, cancellation
    // or a TLS retry to callers.
    agent.shutdown();
    let joined = worker.join();
    job.check()?;
    joined.map_err(|_| anyhow!("下载线程意外退出"))?;
    result
}
fn transfer(
    agent: &ureq::Agent,
    request: &Request<'_>,
    file: &File,
    job: &Job,
) -> Result<Response> {
    job.check()?;
    let mut call = agent.get(request.url);
    if let Some(range) = request.range {
        call = call.header("Range", format!("bytes={range}"));
    }
    let failed =
        |error: ureq::Error| anyhow!(error).context(format!("符号下载失败: {}", request.url));
    let response = call.call().map_err(failed)?;
    job.check()?;
    let status = response.status().as_u16();
    if status >= 400 {
        return Err(HttpError {
            status,
            url: request.url.into(),
        }
        .into());
    }
    ensure!(
        response.status().is_success(),
        "符号下载返回意外状态 HTTP {status}：{}",
        request.url
    );
    let content_range = response
        .headers()
        .get("content-range")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Some(length) = response
        .headers()
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
    {
        ensure!(length <= request.limit, "下载响应超过大小限制");
    }
    let mut body = response.into_body().into_reader();
    let mut output = file;
    let mut written = 0u64;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        job.check()?;
        let read = body
            .read(&mut buffer)
            .with_context(|| format!("符号下载中断: {}", request.url))?;
        let Some(chunk) = buffer.get(..read).filter(|chunk| !chunk.is_empty()) else {
            break;
        };
        job.check()?;
        written += read as u64;
        ensure!(written <= request.limit, "下载响应超过大小限制");
        output.write_all(chunk)?;
    }
    job.check()?;
    output.flush()?;
    Ok(Response {
        status,
        content_range,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Seek},
        net::TcpListener,
        sync::atomic::Ordering,
        time::Instant,
    };
    /// Serve one canned response per connection, recording each request head.
    fn serve(responses: Vec<Vec<u8>>) -> (String, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                while reader.read_line(&mut head).unwrap() > 2 && !head.ends_with("\r\n\r\n") {}
                requests.push(head);
                let _ = stream.write_all(&response);
            }
            requests
        });
        (url, handle)
    }
    fn reply(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }
    fn get(url: &str, range: Option<&str>, limit: u64, job: &Job) -> Result<(Response, Vec<u8>)> {
        let mut file = tempfile::tempfile()?;
        let response = download(
            Request {
                url,
                range,
                limit,
                timeout: Duration::from_secs(10),
                https_only: false,
            },
            file.try_clone()?,
            job,
        )?;
        file.rewind()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok((response, bytes))
    }
    #[test]
    fn body_and_range_headers_round_trip() {
        let (url, server) = serve(vec![reply(
            "206 Partial Content",
            "Content-Range: bytes 2-4/9\r\n",
            b"abc",
        )]);
        let (response, bytes) = get(&url, Some("2-4"), 16, &Job::default()).unwrap();
        assert_eq!(bytes, b"abc");
        assert_eq!(response.status, 206);
        assert_eq!(response.content_range.as_deref(), Some("bytes 2-4/9"));
        let head = server.join().unwrap().remove(0).to_ascii_lowercase();
        assert!(head.contains("range: bytes=2-4\r\n"), "{head}");
        assert!(!head.contains("accept-encoding"), "{head}");
    }
    #[test]
    fn http_errors_keep_their_status_for_the_404_fallback() {
        let (url, server) = serve(vec![reply("404 Not Found", "", b"gone")]);
        let error = get(&url, None, 16, &Job::default()).unwrap_err();
        assert!(super::super::is_not_found(&error), "{error:#}");
        server.join().unwrap();
        let (url, server) = serve(vec![reply("503 Unavailable", "", b"")]);
        let error = get(&url, None, 16, &Job::default()).unwrap_err();
        assert_eq!(error.downcast_ref::<HttpError>().unwrap().status, 503);
        server.join().unwrap();
    }
    #[test]
    fn oversized_bodies_are_rejected() {
        let (url, server) = serve(vec![reply("200 OK", "", &[7; 32])]);
        let error = get(&url, None, 31, &Job::default()).unwrap_err();
        assert!(error.to_string().contains("大小限制"), "{error:#}");
        server.join().unwrap();
        // Oversized Content-Length header is rejected even before streaming the body.
        let header_only =
            b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n".to_vec();
        let (url, server) = serve(vec![header_only]);
        let error = get(&url, None, 1024, &Job::default()).unwrap_err();
        assert!(error.to_string().contains("大小限制"), "{error:#}");
        server.join().unwrap();
    }
    #[test]
    fn redirects_are_followed() {
        let (url, server) = serve(vec![
            reply("302 Found", "Location: /next\r\n", b""),
            reply("200 OK", "", b"final"),
        ]);
        let (_, bytes) = get(&url, None, 16, &Job::default()).unwrap();
        assert_eq!(bytes, b"final");
        server.join().unwrap();
    }
    #[test]
    fn plain_http_is_refused_before_any_connection() {
        let file = tempfile::tempfile().unwrap();
        let error = download(
            Request {
                url: "http://127.0.0.1:9/",
                range: None,
                limit: 16,
                timeout: Duration::from_secs(5),
                https_only: true,
            },
            file,
            &Job::default(),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("https only"), "{error:#}");
    }
    fn cancelled_connection_closes(scheme: &str, response: Option<&'static [u8]>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("{scheme}://{}/", listener.local_addr().unwrap());
        let tls = scheme == "https";
        let timeout = Duration::from_secs(10);
        let cancellation_deadline = if cfg!(windows) {
            // Winsock shutdown can leave a pending receive until its timeout.
            timeout + Duration::from_secs(2)
        } else {
            Duration::from_secs(3)
        };
        let job = Job::default();
        let cancel = job.cancel.clone();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (check_tx, check_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            if tls {
                // Stall after receiving ClientHello, before the TLS handshake completes.
                assert!(stream.read(&mut [0; 1024]).unwrap() > 0);
            } else {
                let mut reader = BufReader::new(&mut stream);
                let mut head = String::new();
                while reader.read_line(&mut head).unwrap() > 0 && !head.ends_with("\r\n\r\n") {}
                if let Some(response) = response {
                    stream.write_all(response).unwrap();
                }
            }
            ready_tx.send(()).unwrap();
            check_rx.recv_timeout(Duration::from_secs(15)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let closed = loop {
                match stream.read(&mut [0; 4096]) {
                    Ok(0) => break true,
                    Ok(_) => continue,
                    Err(error) => break error.kind() == std::io::ErrorKind::ConnectionReset,
                }
            };
            // Release even a broken client's blocked worker before failing the test.
            let _ = stream.shutdown(std::net::Shutdown::Both);
            closed
        });
        let client = thread::spawn(move || {
            download(
                Request {
                    url: &url,
                    range: None,
                    limit: 1024,
                    timeout,
                    https_only: tls,
                },
                tempfile::tempfile().unwrap(),
                &job,
            )
        });
        ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        // Ensure the response-body case is blocked inside read, not at the
        // job.check immediately before it. Header/TLS cases block inside call.
        thread::sleep(Duration::from_millis(150));
        let started = Instant::now();
        cancel.store(true, Ordering::Relaxed);
        let error = client.join().unwrap().unwrap_err();
        check_tx.send(()).unwrap();
        let closed = server.join().unwrap();
        assert!(error.to_string().contains("cancelled"), "{error:#}");
        assert!(started.elapsed() < cancellation_deadline);
        assert!(closed, "cancelled download left the peer connection open");
    }

    #[test]
    fn cancellation_closes_a_connection_waiting_for_headers() {
        cancelled_connection_closes("http", None);
    }

    #[test]
    fn cancellation_closes_a_connection_waiting_for_body() {
        cancelled_connection_closes(
            "http",
            Some(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"),
        );
    }

    #[test]
    fn cancellation_does_not_accept_a_close_delimited_partial_body() {
        cancelled_connection_closes(
            "http",
            Some(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial"),
        );
    }

    #[test]
    fn cancellation_closes_a_connection_during_tls_handshake() {
        cancelled_connection_closes("https", None);
    }

    #[test]
    fn already_cancelled_jobs_do_not_open_a_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let job = Job::default();
        job.cancel.store(true, Ordering::Relaxed);
        let error = get(
            &format!("http://{}/", listener.local_addr().unwrap()),
            None,
            16,
            &job,
        )
        .unwrap_err();
        assert!(error.to_string().contains("cancelled"));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn loopback_proxy_bypass_excludes_remote_plain_http_pools() {
        for loopback in [
            "http://127.0.0.1:8080/",
            "https://127.0.0.1:8443/path",
            "http://127.0.0.2/",
            "http://[::1]:8080/",
            "https://[::1]/",
            "http://[::ffff:127.0.0.1]:8080/",
            "http://localhost:8080/",
            "https://LOCALHOST/",
            "http://sub.localhost/test",
        ] {
            assert!(
                is_loopback_url(loopback),
                "should treat as loopback: {loopback}"
            );
        }
        for remote in [
            "http://ddebs.ubuntu.com/pool/main/l/",
            "http://ddebs.ubuntu.com/pool/main/l/linux/foo.ddeb",
            "https://debuginfod.ubuntu.com/buildid/abc/debuginfo",
            "https://archive.ubuntu.com/ubuntu/pool/main/l/",
            "http://localhost.evil.test/",
            "http://127.0.0.1.evil.test/",
            "http://127.0.0.1@ddebs.ubuntu.com/",
            "http://[::1]evil/",
            "http://127.0.0.1:99999/",
            "ftp://127.0.0.1/",
        ] {
            assert!(
                !is_loopback_url(remote),
                "must keep proxy for remote/invalid URL: {remote}"
            );
        }
    }
}

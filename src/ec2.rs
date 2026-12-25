//! The user data of the EC2 instance this machine is, for `tailnetd --config vm:user-data` (Go
//! `ipn/conffile/cloudconf.go`).

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

/// The instance metadata service: link-local, so it answers on the instance itself and nowhere else.
pub(crate) const METADATA_URL: &str = "http://169.254.169.254";

/// How long one request may take. Go sets no limit. Off EC2 nothing may answer at this address, and
/// `optional:vm:user-data` must then still start the daemon.
const TIMEOUT: Duration = Duration::from_secs(5);

/// EC2 allows 16 KiB of user data.
const MAX_BODY: u64 = 1024 * 1024;

/// The user data that the metadata service at `base` ([`METADATA_URL`]) holds. Blocking.
///
/// It asks for a session token first (IMDSv2). A failure there is reported only if the user data cannot
/// be read either, because an instance can allow requests without a token (IMDSv1).
pub(crate) fn user_data(base: &str) -> Result<Vec<u8>> {
    let token = session_token(base);
    let request = limited(crate::httpclient::agent().get(format!("{base}/latest/user-data")));
    let request = match &token {
        Ok(token) => request.header("X-aws-ec2-metadata-token", token),
        Err(_) => request,
    };
    body(request.call()).map_err(|e| match token {
        Ok(_) => e.context("failed to get VM user data"),
        Err(token) => {
            anyhow!(
                "failed to get VM user data: {e:#}; also failed to get metadata token: {token:#}"
            )
        }
    })
}

fn session_token(base: &str) -> Result<String> {
    let request = limited(crate::httpclient::agent().put(format!("{base}/latest/api/token")))
        .header("X-aws-ec2-metadata-token-ttl-seconds", "300");
    let token = String::from_utf8(body(request.send_empty())?).context("it is not text")?;
    Ok(token.trim().to_owned())
}

/// A request that stays on this link: no proxy and no redirect may see the token or the user data.
fn limited<B>(request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
    request
        .config()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(TIMEOUT))
        .build()
}

fn body(response: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Vec<u8>> {
    let mut response = response?;
    if response.status() != ureq::http::StatusCode::OK {
        bail!("{}", response.status());
    }
    Ok(response
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_vec()?)
}

/// A metadata service on this machine.
#[cfg(test)]
pub(crate) mod fake {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    pub(crate) const TOKEN: &str = "the-token";

    /// Answer the token request with `token` and the user data request with `user_data`, each an HTTP
    /// status line and a body. Returns the base URL, and the requests once both came.
    pub(crate) fn metadata_service(
        token: (&'static str, &'static str),
        user_data: (&'static str, &'static str),
    ) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let server = std::thread::spawn(move || {
            [token, user_data]
                .into_iter()
                .map(|(status, body)| {
                    let (stream, _) = listener.accept().expect("accept");
                    let mut lines = BufReader::new(&stream).lines();
                    let mut head = Vec::new();
                    while let Some(Ok(line)) = lines.next().filter(|l| !matches!(l, Ok(l) if l.is_empty())) {
                        head.push(line.to_ascii_lowercase());
                    }
                    let length = body.len();
                    write!(
                        &stream,
                        "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
                    )
                    .expect("answer");
                    head.join("\n")
                })
                .collect()
        });
        (base, server)
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{TOKEN, metadata_service};
    use super::user_data;

    #[test]
    fn user_data_is_read_with_a_session_token() {
        let (base, server) = metadata_service(("200 OK", "the-token\n"), ("200 OK", "the data"));
        assert_eq!(user_data(&base).expect("user data"), b"the data");
        let requests = server.join().expect("server");
        assert!(requests[0].starts_with("put /latest/api/token "));
        assert!(requests[0].contains("x-aws-ec2-metadata-token-ttl-seconds: 300"));
        assert!(requests[1].starts_with("get /latest/user-data "));
        assert!(requests[1].contains(&format!("x-aws-ec2-metadata-token: {TOKEN}")));
    }

    #[test]
    fn a_failed_token_request_matters_only_if_the_user_data_fails_too() {
        let (base, server) = metadata_service(("403 Forbidden", ""), ("200 OK", "the data"));
        assert_eq!(user_data(&base).expect("user data"), b"the data");
        assert!(!server.join().expect("server")[1].contains("x-aws-ec2-metadata-token"));

        let (base, _server) = metadata_service(("403 Forbidden", ""), ("401 Unauthorized", ""));
        let error = format!("{:#}", user_data(&base).expect_err("no user data"));
        assert!(error.contains("401 Unauthorized"), "{error}");
        assert!(error.contains("403 Forbidden"), "{error}");
    }

    /// Neither the token nor the user data may leave this link, so the host that a redirect names is
    /// never contacted.
    #[test]
    fn a_redirect_is_not_followed() {
        let elsewhere = || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("addr");
            let found = format!("302 Found\r\nLocation: http://{addr}/");
            (listener, &*found.leak())
        };
        let (token_target, found) = elsewhere();
        let (base, _server) = metadata_service((found, ""), ("200 OK", "the data"));
        let without_token = user_data(&base);
        let (data_target, found) = elsewhere();
        let (base, _server) = metadata_service(("200 OK", TOKEN), (found, ""));
        let redirected = user_data(&base);

        let contacted = [token_target, data_target].map(|target| target.accept().is_ok());
        assert_eq!(contacted, [false, false], "[token, user data] redirect");
        assert_eq!(without_token.expect("user data"), b"the data");
        let error = format!("{:#}", redirected.expect_err("no user data"));
        assert!(error.contains("302 Found"), "{error}");
    }
}

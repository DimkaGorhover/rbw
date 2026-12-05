use anyhow::Context as _;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

pub struct Sock(tokio::net::UnixStream);

impl Sock {
    pub fn new(s: tokio::net::UnixStream) -> Self {
        Self(s)
    }

    pub async fn send(
        &mut self,
        res: &rbw::protocol::Response,
    ) -> anyhow::Result<()> {
        if let rbw::protocol::Response::Error { error } = res {
            log::warn!("{error}");
        }

        let Self(sock) = self;
        sock.write_all(
            serde_json::to_string(res)
                .context("failed to serialize message")?
                .as_bytes(),
        )
        .await
        .context("failed to write message to socket")?;
        sock.write_all(b"\n")
            .await
            .context("failed to write message to socket")?;
        Ok(())
    }

    /// Resolves once the client hangs up; anything it sends is discarded.
    pub async fn closed(&mut self) {
        use tokio::io::AsyncReadExt as _;
        let Self(sock) = self;
        let mut buf = [0_u8; 64];
        while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
    }

    pub async fn recv(
        &mut self,
    ) -> anyhow::Result<std::result::Result<rbw::protocol::Request, String>>
    {
        let Self(sock) = self;
        let mut buf = tokio::io::BufStream::new(sock);
        let mut line = String::new();
        buf.read_line(&mut line)
            .await
            .context("failed to read message from socket")?;
        Ok(parse_request(&line))
    }
}

// serde errors can echo string values, so only the error position and kind
// are reported, never the message text
fn parse_request(line: &str) -> Result<rbw::protocol::Request, String> {
    serde_json::from_str(line).map_err(|e| {
        format!(
            "failed to parse message ({:?} error at line {} column {})",
            e.classify(),
            e.line(),
            e.column()
        )
    })
}

pub fn listen() -> anyhow::Result<tokio::net::UnixListener> {
    let path = rbw::dirs::socket_file();
    // if the socket already doesn't exist, that's fine
    let _ = std::fs::remove_file(&path);
    let sock = tokio::net::UnixListener::bind(&path)
        .context("failed to listen on socket")?;
    log::debug!("listening on socket {}", path.to_string_lossy());
    Ok(sock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closed_resolves_when_the_client_hangs_up() {
        let (agent, client) = tokio::net::UnixStream::pair().unwrap();
        let mut sock = Sock::new(agent);
        drop(client);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            sock.closed(),
        )
        .await
        .unwrap();
    }

    #[test]
    fn parse_error_omits_request_contents() {
        let line = r#"{"action":{"Login":{"explicit":"hunter2"}}}"#;
        let err = parse_request(line).unwrap_err();
        assert!(!err.contains("hunter2"), "{err}");
        assert!(err.contains("Data error"), "{err}");
    }
}

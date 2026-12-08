use std::io::{BufRead as _, Write as _};

use anyhow::Context as _;

// by value so it works directly as a map_err callback
#[allow(clippy::needless_pass_by_value)]
fn dir_error(e: rbw::error::Error) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

pub struct Sock(std::os::unix::net::UnixStream);

impl Sock {
    // not returning anyhow::Result here because we want to be able to handle
    // specific kinds of std::io::Results differently
    pub fn connect() -> std::io::Result<Self> {
        // the socket dir may be a pre-created /tmp path: make it ours (or
        // fail) before connecting
        rbw::dirs::make_runtime().map_err(dir_error)?;
        Ok(Self(std::os::unix::net::UnixStream::connect(
            rbw::dirs::socket_file(),
        )?))
    }

    pub fn send(
        &mut self,
        msg: &rbw::protocol::Request,
    ) -> anyhow::Result<()> {
        let Self(sock) = self;
        sock.write_all(
            serde_json::to_string(msg)
                .context("failed to serialize message to agent")?
                .as_bytes(),
        )
        .context("failed to send message to agent")?;
        sock.write_all(b"\n")
            .context("failed to send message to agent")?;
        Ok(())
    }

    pub fn recv(&mut self) -> anyhow::Result<rbw::protocol::Response> {
        let Self(sock) = self;
        let mut buf = std::io::BufReader::new(sock);
        loop {
            let mut line = String::new();
            buf.read_line(&mut line)
                .context("failed to read message from agent")?;
            match serde_json::from_str(&line)
                .context("failed to parse message from agent")?
            {
                rbw::protocol::Response::Progress { message } => {
                    eprintln!(
                        "{}",
                        crate::commands::strip_unprintable(&message)
                    );
                }
                res => return Ok(res),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dir_error_is_other() {
        let file = std::path::PathBuf::from("/tmp/rbw-test-dir");
        let e = rbw::error::Error::CreateDirectory {
            source: std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            ),
            file,
        };
        let e = dir_error(e);
        assert_eq!(e.kind(), std::io::ErrorKind::Other);
        assert!(e.to_string().contains("/tmp/rbw-test-dir"));
    }

    #[test]
    fn recv_skips_progress_lines() {
        let (client, mut agent) =
            std::os::unix::net::UnixStream::pair().unwrap();
        agent
            .write_all(
                b"{\"type\":\"Progress\",\"message\":\"touch your key\"}\n\
                  {\"type\":\"Progress\",\"message\":\"still waiting\"}\n\
                  {\"type\":\"Ack\"}\n",
            )
            .unwrap();
        drop(agent);
        assert!(matches!(
            Sock(client).recv().unwrap(),
            rbw::protocol::Response::Ack
        ));
    }
}

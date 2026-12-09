use futures_util::{SinkExt as _, StreamExt as _};

// SignalR pings about every 15 s, so 60 s of silence means a dead link.
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

// SignalR messagepack ping: length 2, array of one element, type 6. The
// server drops clients that stay silent for about 30 s.
const PING: &[u8] = &[0x02, 0x91, 0x06];

#[derive(Clone, Copy, Debug)]
pub enum Message {
    Sync,
    Logout,
}

pub struct Handler {
    read_handle: Option<tokio::task::JoinHandle<()>>,
    sending_channels: std::sync::Arc<
        tokio::sync::RwLock<Vec<tokio::sync::mpsc::UnboundedSender<Message>>>,
    >,
}

impl Handler {
    pub fn new() -> Self {
        Self {
            read_handle: None,
            sending_channels: std::sync::Arc::new(tokio::sync::RwLock::new(
                Vec::new(),
            )),
        }
    }

    pub fn channels(
        &self,
    ) -> std::sync::Arc<
        tokio::sync::RwLock<Vec<tokio::sync::mpsc::UnboundedSender<Message>>>,
    > {
        self.sending_channels.clone()
    }

    // the connection is made without holding the agent's state lock, so two
    // syncs can race to connect: keep the first, drop the second's reader
    pub fn set_connection(&mut self, conn: Connection) {
        if self.is_connected() {
            conn.abort();
            return;
        }
        self.read_handle = Some(conn);
    }

    pub fn is_connected(&self) -> bool {
        self.read_handle.as_ref().is_some_and(|h| !h.is_finished())
    }

    pub async fn get_channel(
        &self,
    ) -> tokio::sync::mpsc::UnboundedReceiver<Message> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.sending_channels.write().await.push(tx);
        rx
    }
}

pub type Connection = tokio::task::JoinHandle<()>;

pub async fn subscribe_to_notifications(
    url: String,
    sending_channels: std::sync::Arc<
        tokio::sync::RwLock<Vec<tokio::sync::mpsc::UnboundedSender<Message>>>,
    >,
) -> Result<Connection, Box<dyn std::error::Error>> {
    let url = url::Url::parse(url.as_str())?;
    let (ws_stream, _response) = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio_tungstenite::connect_async(url),
    )
    .await
    .map_err(|_| "timed out connecting to the notifications server")??;
    let (mut write, read) = ws_stream.split();

    write
        .send(tokio_tungstenite::tungstenite::Message::Text(
            "{\"protocol\":\"messagepack\",\"version\":1}\x1e".into(),
        ))
        .await?;

    let read_future = async move {
        let sending_channels = &sending_channels;
        let (mut write, mut read) = (write, read);
        loop {
            match tokio::time::timeout(READ_TIMEOUT, read.next()).await {
                Err(_) => {
                    log::warn!("notifications: no message for 60 s, reconnecting at next sync");
                    break;
                }
                Ok(None) => break,
                Ok(Some(Ok(message))) => {
                    if write
                        .send(
                            tokio_tungstenite::tungstenite::Message::Binary(
                                PING.to_vec().into(),
                            ),
                        )
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if let Some(message) = parse_message(message) {
                        let sending_channels = sending_channels.read().await;
                        let sending_channels = sending_channels.as_slice();
                        for channel in sending_channels {
                            channel.send(message).unwrap();
                        }
                    }
                }
                Ok(Some(Err(e))) => {
                    eprintln!("websocket error: {e:?}");
                }
            }
        }
        log::debug!("notifications: reader ended");
    };

    Ok(tokio::spawn(read_future))
}

fn parse_message(
    message: tokio_tungstenite::tungstenite::Message,
) -> Option<Message> {
    let tokio_tungstenite::tungstenite::Message::Binary(data) = message
    else {
        return None;
    };

    // a frame holds several messages, each behind a varint length (7 bits
    // per byte, low group first); a sync must not hide behind a ping
    let mut rest: &[u8] = &data;
    let mut result = None;
    while !rest.is_empty() {
        let mut len = 0usize;
        let mut used = 0;
        loop {
            let (Some(&b), true) = (rest.get(used), used < 5) else {
                return result;
            };
            len |= usize::from(b & 0x7f) << (7 * used);
            used += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        let Some(body) = rest.get(used..used.saturating_add(len)) else {
            break;
        };
        rest = &rest[used + len..];
        match parse_one(body) {
            Some(Message::Logout) => return Some(Message::Logout),
            Some(Message::Sync) => result = Some(Message::Sync),
            None => {}
        }
    }
    result
}

fn parse_one(body: &[u8]) -> Option<Message> {
    let unpacked_messagepack = rmpv::decode::read_value(&mut &*body).ok()?;

    let unpacked_message = unpacked_messagepack.as_array()?;
    let message_type = unpacked_message.first()?.as_u64()?;
    // invocation
    if message_type != 1 {
        return None;
    }
    let target = unpacked_message.get(3)?.as_str()?;
    if target != "ReceiveMessage" {
        return None;
    }

    let args = unpacked_message.get(4)?.as_array()?;
    let map = args.first()?.as_map()?;
    for (k, v) in map {
        if k.as_str()? == "Type" {
            let ty = v.as_i64()?;
            return match ty {
                11 => Some(Message::Logout),
                _ => Some(Message::Sync),
            };
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::Message as Ws;

    fn frame_with(target: &str, ty: i64, pad: usize) -> Ws {
        use rmpv::Value;
        let body = Value::Array(vec![
            1.into(),
            Value::Map(vec![]),
            Value::Nil,
            target.into(),
            Value::Array(vec![Value::Map(vec![
                ("Type".into(), ty.into()),
                ("Pad".into(), "x".repeat(pad).into()),
            ])]),
        ]);
        let mut payload = Vec::new();
        rmpv::encode::write_value(&mut payload, &body).unwrap();
        let mut len = payload.len();
        let mut data = Vec::new();
        loop {
            let byte = u8::try_from(len & 0x7f).unwrap();
            len >>= 7;
            if len == 0 {
                data.push(byte);
                break;
            }
            data.push(byte | 0x80);
        }
        data.extend(payload);
        Ws::Binary(data.into())
    }

    fn frame(ty: i64) -> Ws {
        frame_with("ReceiveMessage", ty, 0)
    }

    #[test]
    fn logout_and_sync() {
        assert!(matches!(parse_message(frame(11)), Some(Message::Logout)));
        assert!(matches!(parse_message(frame(0)), Some(Message::Sync)));
    }

    #[test]
    fn two_byte_length_prefix() {
        let msg = frame_with("ReceiveMessage", 11, 200);
        let Ws::Binary(data) = &msg else {
            unreachable!()
        };
        assert!(data[0] & 0x80 != 0 && data[1] & 0x80 == 0);
        assert!(matches!(parse_message(msg), Some(Message::Logout)));
    }

    #[test]
    fn test_ping_bytes_parse_as_ping() {
        assert_eq!(PING, &[0x02, 0x91, 0x06]);
        assert!(parse_message(Ws::Binary(PING.to_vec().into())).is_none());
    }

    fn bytes(ws: Ws) -> Vec<u8> {
        let Ws::Binary(data) = ws else { unreachable!() };
        data.to_vec()
    }

    #[test]
    fn test_frame_ping_then_logout() {
        let mut data = PING.to_vec();
        data.extend(bytes(frame(11)));
        assert!(matches!(
            parse_message(Ws::Binary(data.into())),
            Some(Message::Logout)
        ));
    }

    #[test]
    fn test_frame_truncated_second() {
        let mut data = bytes(frame(0));
        data.extend([0x7f, 0x91]);
        assert!(matches!(
            parse_message(Ws::Binary(data.into())),
            Some(Message::Sync)
        ));
    }

    #[test]
    fn test_frame_overlong_length_stops() {
        assert!(parse_message(Ws::Binary(vec![0x80; 9].into())).is_none());
    }

    #[test]
    fn ignores_other_input() {
        // message type 6 (ping)
        assert!(parse_message(Ws::Binary(vec![2, 0x91, 6].into())).is_none());
        assert!(parse_message(frame_with("Other", 11, 0)).is_none());
        assert!(parse_message(Ws::Text("hi".into())).is_none());
        assert!(parse_message(Ws::Binary(vec![0x80].into())).is_none());
        assert!(parse_message(Ws::Binary(vec![].into())).is_none());
    }
}

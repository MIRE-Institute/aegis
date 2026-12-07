//! Length-prefixed frames. The length is checked before the body is allocated.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use aegis_primitives::MAX_BLOCK_BYTES;

/// One block plus the message wrapper. A larger length closes the connection.
pub const MAX_FRAME: usize = MAX_BLOCK_BYTES + 64 * 1024;

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame length is outside the cap",
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length"))?;
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await
}

/// Why a socket stopped or a frame was refused.
///
/// These stay separate so a TLS failure or a timeout is not stored as a
/// malformed application frame, and a clean close is not stored as one either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionFault {
    /// Peer closed or reset the socket, or the local side hung up.
    Disconnect,
    /// Handshake, write, or block-request timer elapsed.
    Timeout,
    /// The TLS stack rejected the handshake or a record.
    Tls,
    /// The length prefix or the bytes after it are not a legal frame.
    Malformed,
    /// An authenticated peer sent a frame this process will not accept.
    PeerViolation(ViolationReason),
}

/// Why an authenticated frame was rejected.
///
/// Sync responses this process asked for are not one of these. A frame-rate
/// hit is gossip or transactions, not a block body served for an open request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViolationReason {
    /// Unsolicited gossip or transactions exceeded the per-second cap.
    FrameRate,
    /// A header, block, or pong arrived with no matching request.
    Unexpected,
    /// A header batch was not a legal extension of the chain.
    InvalidTransition,
    /// The frame decoded as bytes but not as a message.
    Decode,
    /// A rejected frame that is none of the cases above.
    ///
    /// Present so a new rejection can be counted without reusing another reason.
    /// No current path constructs it.
    #[allow(dead_code)]
    Other,
}

pub fn classify_read(err: &io::Error) -> SessionFault {
    match err.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected => SessionFault::Disconnect,
        io::ErrorKind::TimedOut => SessionFault::Timeout,
        _ if is_rustls(err) => SessionFault::Tls,
        _ => SessionFault::Malformed,
    }
}

fn is_rustls(err: &io::Error) -> bool {
    // `io::Error::source` skips the custom payload and returns that payload's
    // source. The rustls error itself is the payload, so start at `get_ref`.
    let Some(inner) = err.get_ref() else {
        return false;
    };
    if inner.downcast_ref::<rustls::Error>().is_some() {
        return true;
    }
    let mut current = std::error::Error::source(inner);
    while let Some(next) = current {
        if next.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }
        current = next.source();
    }
    false
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame length is outside the cap",
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_huge_length_does_not_allocate_the_body() {
        let (mut client, mut server) = tokio::io::duplex(16);
        client.write_all(&u32::MAX.to_le_bytes()).await.unwrap();
        let err = read_frame(&mut server).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(classify_read(&err), SessionFault::Malformed);
    }

    #[test]
    fn closes_timeouts_and_tls_are_not_malformed_frames() {
        let closed = io::Error::new(io::ErrorKind::UnexpectedEof, "closed");
        assert_eq!(classify_read(&closed), SessionFault::Disconnect);
        let reset = io::Error::new(io::ErrorKind::ConnectionReset, "reset");
        assert_eq!(classify_read(&reset), SessionFault::Disconnect);
        let timed = io::Error::new(io::ErrorKind::TimedOut, "timer");
        assert_eq!(classify_read(&timed), SessionFault::Timeout);
        let tls = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::General("handshake".into()),
        );
        assert_eq!(classify_read(&tls), SessionFault::Tls);
    }
}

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

/// A closed socket is not a malformed message. An illegal length is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameFault {
    Disconnect,
    Violation,
}

pub fn classify_io(err: &io::Error) -> FrameFault {
    match err.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::NotConnected
        | io::ErrorKind::TimedOut => FrameFault::Disconnect,
        _ => FrameFault::Violation,
    }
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
        assert_eq!(classify_io(&err), FrameFault::Violation);
    }

    #[test]
    fn a_closed_socket_is_not_a_protocol_violation() {
        let err = io::Error::new(io::ErrorKind::UnexpectedEof, "closed");
        assert_eq!(classify_io(&err), FrameFault::Disconnect);
        let reset = io::Error::new(io::ErrorKind::ConnectionReset, "reset");
        assert_eq!(classify_io(&reset), FrameFault::Disconnect);
    }
}

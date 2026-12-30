//! Length-prefixed JSON framing for local unix sockets (plan section 3.2).
//!
//! A frame is a 4-byte big-endian length followed by that many bytes of
//! UTF-8 JSON. Frames above a per-socket limit are refused before any
//! allocation, so a client cannot make a daemon allocate arbitrary memory.

use std::io::{self, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Default frame limit: enough for a full config plus margin.
pub const MAX_FRAME: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {0} bytes exceeds the limit of {1}")]
    TooLarge(usize, usize),
    #[error("malformed message: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
}

fn encode<T: Serialize>(msg: &T, max: usize) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(msg)?;
    if body.len() > max {
        return Err(FrameError::TooLarge(body.len(), max));
    }
    let len = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(body.len(), max))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Writes one frame (blocking).
pub fn write_frame<W: Write, T: Serialize>(
    w: &mut W,
    msg: &T,
    max: usize,
) -> Result<(), FrameError> {
    w.write_all(&encode(msg, max)?)?;
    w.flush()?;
    Ok(())
}

/// Reads one frame (blocking). Returns `Ok(None)` on a clean end of stream
/// before a new frame starts.
pub fn read_frame<R: Read, T: DeserializeOwned>(
    r: &mut R,
    max: usize,
) -> Result<Option<T>, FrameError> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(FrameError::TooLarge(len, max));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}

/// Async versions for tokio-based daemons.
#[cfg(feature = "tokio")]
pub mod tokio_io {
    use super::{FrameError, encode};
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
        w: &mut W,
        msg: &T,
        max: usize,
    ) -> Result<(), FrameError> {
        w.write_all(&encode(msg, max)?).await?;
        w.flush().await?;
        Ok(())
    }

    /// Reads one frame and returns the raw JSON bytes, so the caller can
    /// report a parse error for a frame that was received intact.
    pub async fn read_frame_bytes<R: AsyncRead + Unpin>(
        r: &mut R,
        max: usize,
    ) -> Result<Option<Vec<u8>>, FrameError> {
        let mut len = [0u8; 4];
        match r.read_exact(&mut len).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_be_bytes(len) as usize;
        if len > max {
            return Err(FrameError::TooLarge(len, max));
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await?;
        Ok(Some(body))
    }

    pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
        r: &mut R,
        max: usize,
    ) -> Result<Option<T>, FrameError> {
        match read_frame_bytes(r, max).await? {
            Some(b) => Ok(Some(serde_json::from_slice(&b)?)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &vec![1u32, 2, 3], MAX_FRAME).unwrap();
        write_frame(&mut buf, &"second", MAX_FRAME).unwrap();
        let mut r = &buf[..];
        assert_eq!(
            read_frame::<_, Vec<u32>>(&mut r, MAX_FRAME).unwrap(),
            Some(vec![1, 2, 3])
        );
        assert_eq!(
            read_frame::<_, String>(&mut r, MAX_FRAME).unwrap(),
            Some("second".into())
        );
        assert_eq!(read_frame::<_, String>(&mut r, MAX_FRAME).unwrap(), None);
    }

    #[test]
    fn oversized_length_is_refused_without_allocating() {
        let buf = u32::MAX.to_be_bytes();
        let mut r = &buf[..];
        assert!(matches!(
            read_frame::<_, String>(&mut r, MAX_FRAME),
            Err(FrameError::TooLarge(..))
        ));
    }

    #[test]
    fn oversized_message_is_not_sent() {
        let mut buf = Vec::new();
        let big = "x".repeat(100);
        assert!(matches!(
            write_frame(&mut buf, &big, 10),
            Err(FrameError::TooLarge(..))
        ));
        assert!(buf.is_empty());
    }

    #[test]
    fn truncated_body_is_an_error() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &"hello", MAX_FRAME).unwrap();
        buf.truncate(buf.len() - 1);
        let mut r = &buf[..];
        assert!(read_frame::<_, String>(&mut r, MAX_FRAME).is_err());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn async_roundtrip() {
        let (mut a, mut b) = tokio::net::UnixStream::pair().unwrap();
        tokio_io::write_frame(&mut a, &42u8, MAX_FRAME)
            .await
            .unwrap();
        drop(a);
        assert_eq!(
            tokio_io::read_frame::<_, u8>(&mut b, MAX_FRAME)
                .await
                .unwrap(),
            Some(42)
        );
        assert_eq!(
            tokio_io::read_frame::<_, u8>(&mut b, MAX_FRAME)
                .await
                .unwrap(),
            None
        );
    }
}

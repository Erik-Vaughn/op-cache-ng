//! Sending and receiving frames over a connection.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::{HEADER_LEN, payload_len};

/// Read the next frame and return its payload, which is wiped when
/// dropped. A stream that ends before the frame starts gives `None`, since
/// the peer is done. One that ends partway through is
/// [`UnexpectedEof`](io::ErrorKind::UnexpectedEof), and a header over
/// [`MAX_PAYLOAD`](super::MAX_PAYLOAD) is
/// [`InvalidData`](io::ErrorKind::InvalidData), refused before anything past
/// the header is read or allocated.
///
/// Dropping the future partway loses what it has read, so a stream whose read
/// timed out can't be read again.
pub async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut header = [0; HEADER_LEN];
    let mut filled = 0;
    while filled < HEADER_LEN {
        match reader.read(&mut header[filled..]).await? {
            0 if filled == 0 => return Ok(None),
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            read => filled += read,
        }
    }
    let len =
        payload_len(header).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    // Sized up front and filled in place, so the payload is never moved and
    // leaves no unwiped copy behind.
    let mut payload = Zeroizing::new(vec![0; len]);
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

/// Write a frame from [`Request::encode`](super::Request::encode) or
/// [`Response::encode`](super::Response::encode), then flush it so it
/// reaches the peer.
pub async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> io::Result<()> {
    writer.write_all(frame).await?;
    writer.flush().await
}

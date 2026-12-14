//! The byte-level pieces of a frame: its header, and a writer and a reader
//! for the integers, keys and length-prefixed bytes in its payload.

use zeroize::Zeroizing;

use super::Error;
use crate::key::Key;

/// The largest payload a frame may carry, 10 MiB. It bounds what a peer can
/// make the other side allocate.
pub const MAX_PAYLOAD: usize = 10 * 1024 * 1024;

/// The size of a length or count: a u32 big-endian.
pub const LENGTH_LEN: usize = 4;

/// The size of a frame header: the payload's length.
pub const HEADER_LEN: usize = LENGTH_LEN;

/// The payload length a frame header announces. A length over
/// [`MAX_PAYLOAD`] is an error, so the receiver can refuse the frame before
/// allocating anything for it.
pub fn payload_len(header: [u8; HEADER_LEN]) -> Result<usize, Error> {
    let len = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
    if len > MAX_PAYLOAD {
        return Err(Error::TooLarge(len));
    }
    Ok(len)
}

/// Encode a frame: the header, then the payload `write` produces. It runs
/// `write` twice, once to measure the payload and once to write it, so the
/// buffer is sized up front from the same code that fills it. The buffer
/// never reallocates, which would leave an unwiped copy behind, and it's
/// wiped when dropped. A payload over [`MAX_PAYLOAD`] is refused before
/// anything is allocated.
pub fn frame(write: impl Fn(&mut Writer<'_>)) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut measure = Writer { len: 0, out: None };
    write(&mut measure);
    let len = measure.len;
    let header = match u32::try_from(len) {
        Ok(header) if len <= MAX_PAYLOAD => header,
        _ => return Err(Error::TooLarge(len)),
    };
    let mut frame = Zeroizing::new(Vec::with_capacity(HEADER_LEN + len));
    frame.extend_from_slice(&header.to_be_bytes());
    write(&mut Writer {
        len: 0,
        out: Some(&mut *frame),
    });
    debug_assert_eq!(frame.len(), HEADER_LEN + len);
    Ok(frame)
}

/// Write a payload's fields for [`frame`], or only adds up their size when
/// it has nowhere to write them.
pub struct Writer<'a> {
    len: usize,
    out: Option<&'a mut Vec<u8>>,
}

impl Writer<'_> {
    pub fn put_u8(&mut self, value: u8) {
        self.put(&[value]);
    }

    pub fn put_u32(&mut self, value: u32) {
        self.put(&value.to_be_bytes());
    }

    pub fn put_u64(&mut self, value: u64) {
        self.put(&value.to_be_bytes());
    }

    pub fn put_key(&mut self, key: &Key) {
        self.put(key.as_bytes());
    }

    /// Write a length or count as a u32. One over `u32::MAX` is only ever
    /// measured, never written: the payload holding it is over the cap, so
    /// [`frame`] refuses it before writing.
    pub fn put_length(&mut self, length: usize) {
        self.put_u32(u32::try_from(length).unwrap_or(u32::MAX));
    }

    /// Write `bytes`, preceded by their length.
    pub fn put_bytes(&mut self, bytes: &[u8]) {
        self.put_length(bytes.len());
        self.put(bytes);
    }

    fn put(&mut self, bytes: &[u8]) {
        self.len = self.len.saturating_add(bytes.len());
        if let Some(out) = &mut self.out {
            out.extend_from_slice(bytes);
        }
    }
}

/// Read a payload's fields in order. Reading past the end is
/// [`Error::Truncated`]. Bytes and strings it returns borrow from the
/// payload rather than copying it.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(payload: &'a [u8]) -> Self {
        Self { rest: payload }
    }

    pub fn read_u8(&mut self) -> Result<u8, Error> {
        let [value] = self.take_array()?;
        Ok(value)
    }

    pub fn read_u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take_array()?))
    }

    pub fn read_u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take_array()?))
    }

    pub fn read_key(&mut self) -> Result<Key, Error> {
        Ok(Key::from_bytes(self.take_array::<{ Key::LEN }>()?))
    }

    /// Read bytes preceded by their length.
    pub fn read_bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = self.read_length()?;
        self.take(len)
    }

    /// Read a UTF-8 string preceded by its length.
    pub fn read_str(&mut self) -> Result<&'a str, Error> {
        std::str::from_utf8(self.read_bytes()?).map_err(|_| Error::NotUtf8)
    }

    /// Read a count, then that many items with `read_item`. Each item takes
    /// at least `min_item_len` bytes, so a count the bytes left can't hold is
    /// [`Error::Truncated`], found before anything is allocated for the items.
    pub fn read_list<T>(
        &mut self,
        min_item_len: usize,
        mut read_item: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let count = self.read_length()?;
        if count.saturating_mul(min_item_len) > self.rest.len() {
            return Err(Error::Truncated);
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(read_item(self)?);
        }
        Ok(items)
    }

    /// End the read. Bytes left over are [`Error::TrailingBytes`].
    pub fn finish(self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingBytes)
        }
    }

    /// Read a length or count. One that doesn't fit in a `usize` can't fit
    /// in the payload either, so it becomes `usize::MAX` and fails later as
    /// [`Error::Truncated`].
    fn read_length(&mut self) -> Result<usize, Error> {
        Ok(usize::try_from(self.read_u32()?).unwrap_or(usize::MAX))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self.rest.split_at_checked(len).ok_or(Error::Truncated)?;
        self.rest = rest;
        Ok(taken)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (taken, rest) = self.rest.split_first_chunk::<N>().ok_or(Error::Truncated)?;
        self.rest = rest;
        Ok(*taken)
    }
}

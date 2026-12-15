use std::io::Write;

use crate::cbor::Cid;
use crate::cbor::encode::{put_cid, put_head};

use crate::car::{Block, BlockRef, CarError};

/// Encode a varint into a stack buffer. Returns the number of bytes written.
#[inline]
fn encode_varint_buf(mut value: u64, buf: &mut [u8; 10]) -> usize {
    let mut i = 0;
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf[i] = byte;
        i += 1;
        if value == 0 {
            break;
        }
    }
    i
}

/// Streaming CAR v1 writer. Writes the header on construction, then
/// accepts blocks one at a time via `write_block`.
pub struct Writer<W: Write> {
    writer: W,
}

impl<W: Write> Writer<W> {
    /// Write the CAR header with the given roots.
    pub fn new(mut writer: W, roots: &[Cid]) -> Result<Self, CarError> {
        // Fast path: 1-root CAR v1 header is always 58 bytes of CBOR (+ 1-byte varint 0x3a):
        // map(2) { "roots": [tag42(cid)], "version": 1 }.
        if let [root] = roots {
            let mut buf = [0u8; 59];
            buf[0] = 58; // varint(58)
            buf[1] = 0xa2; // map(2)
            buf[2..8].copy_from_slice(b"\x65roots");
            buf[8] = 0x81; // array(1)
            buf[9..15].copy_from_slice(&[0xd8, 0x2a, 0x58, 0x25, 0x00, 0x01]);
            buf[15] = root.codec() as u8;
            buf[16] = 0x12;
            buf[17] = 0x20;
            buf[18..50].copy_from_slice(root.hash());
            buf[50..58].copy_from_slice(b"\x67version");
            buf[58] = 0x01; // unsigned(1)
            writer.write_all(&buf)?;
            return Ok(Writer { writer });
        }

        // General multi-root / 0-root CAR header: {"roots": [...CIDs], "version": 1}
        let mut header_buf = Vec::with_capacity(20 + roots.len() * 41);
        header_buf.push(0xa2); // map(2)
        header_buf.extend_from_slice(b"\x65roots");
        put_head(&mut header_buf, 4, roots.len() as u64);
        for cid in roots {
            put_cid(&mut header_buf, cid);
        }
        header_buf.extend_from_slice(b"\x67version\x01");

        let mut vbuf = [0u8; 10];
        let vlen = encode_varint_buf(header_buf.len() as u64, &mut vbuf);
        writer.write_all(&vbuf[..vlen])?;
        writer.write_all(&header_buf)?;

        Ok(Writer { writer })
    }

    /// Write a single block.
    #[inline]
    pub fn write_block(&mut self, block: &Block) -> Result<(), CarError> {
        self.write_block_ref(BlockRef {
            cid: block.cid,
            data: &block.data,
        })
    }

    /// Write a single block whose data is borrowed.
    #[inline]
    pub fn write_block_ref(&mut self, block: BlockRef<'_>) -> Result<(), CarError> {
        let block_len = 36 + block.data.len();

        // Combine varint(block_len) (1..=10B) + 36B CID into a single 46B stack write.
        let mut prefix = [0u8; 46];
        let vlen = encode_varint_buf(
            block_len as u64,
            (&mut prefix[..10]).try_into().unwrap_or(&mut [0u8; 10]),
        );
        prefix[vlen] = 0x01;
        prefix[vlen + 1] = block.cid.codec() as u8;
        prefix[vlen + 2] = 0x12;
        prefix[vlen + 3] = 0x20;
        prefix[vlen + 4..vlen + 36].copy_from_slice(block.cid.hash());
        self.writer.write_all(&prefix[..vlen + 36])?;
        self.writer.write_all(block.data)?;

        Ok(())
    }

    /// Finish writing and return the underlying writer.
    pub fn finish(self) -> W {
        self.writer
    }
}

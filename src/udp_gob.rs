use anyhow::Context;
use std::io::{Read, Write};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacket {
    pub src: String,
    pub payload: Vec<u8>,
}

const GOB_TYPE_DEFINITION: &[u8] = &[
    0x0c, 0xff, 0x81, 0x02, 0x01, 0x02, 0xff, 0x82, 0x00, 0x01, 0x06, 0x00, 0x00, 0x2c, 0xff, 0x83,
    0x03, 0x01, 0x01, 0x09, b'U', b'd', b'p', b'P', b'a', b'c', b'k', b'e', b't', 0x01, 0xff, 0x84,
    0x00, 0x01, 0x02, 0x01, 0x03, b'S', b'r', b'c', 0x01, 0x0c, 0x00, 0x01, 0x07, b'P', b'a', b'y',
    b'l', b'o', b'a', b'd', 0x01, 0xff, 0x82, 0x00, 0x00, 0x00,
];

const GOB_VALUE_TYPE_ID: u64 = 0x84;

pub struct UdpPacketEncoder<W> {
    writer: W,
    wrote_type: bool,
}

impl<W: Write> UdpPacketEncoder<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            wrote_type: false,
        }
    }

    pub fn encode(&mut self, packet: &UdpPacket) -> anyhow::Result<()> {
        let section = encode_section_bytes(packet)?;
        if self.wrote_type {
            self.writer.write_all(&section)?;
        } else {
            let mut out = Vec::with_capacity(GOB_TYPE_DEFINITION.len() + section.len());
            out.extend_from_slice(GOB_TYPE_DEFINITION);
            out.extend_from_slice(&section);
            self.writer.write_all(&out)?;
            self.wrote_type = true;
        }
        Ok(())
    }
}

pub fn encode_packet(packet: &UdpPacket) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut enc = UdpPacketEncoder::new(&mut bytes);
    enc.encode(packet)?;
    Ok(bytes)
}

pub fn decode_packet(input: &[u8]) -> anyhow::Result<UdpPacket> {
    let mut dec = UdpPacketDecoder::new(std::io::Cursor::new(input));
    dec.decode()?
        .ok_or_else(|| anyhow::anyhow!("missing UDP gob packet"))
}

pub struct AsyncUdpPacketEncoder {
    wrote_type: bool,
}

impl AsyncUdpPacketEncoder {
    pub fn new() -> Self {
        Self { wrote_type: false }
    }

    pub async fn write_packet<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        packet: &UdpPacket,
    ) -> anyhow::Result<()> {
        let section = encode_section_bytes(packet)?;
        if self.wrote_type {
            writer.write_all(&section).await?;
        } else {
            let mut out = Vec::with_capacity(GOB_TYPE_DEFINITION.len() + section.len());
            out.extend_from_slice(GOB_TYPE_DEFINITION);
            out.extend_from_slice(&section);
            writer.write_all(&out).await?;
            self.wrote_type = true;
        }
        Ok(())
    }
}

impl Default for AsyncUdpPacketEncoder {
    fn default() -> Self {
        Self::new()
    }
}

pub struct AsyncUdpPacketDecoder {
    sections: Vec<Vec<u8>>,
    saw_type: bool,
}

impl AsyncUdpPacketDecoder {
    pub fn new() -> Self {
        Self {
            sections: Vec::new(),
            saw_type: false,
        }
    }

    pub async fn read_packet<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> anyhow::Result<Option<UdpPacket>> {
        loop {
            if let Some(packet) = self.take_next_packet()? {
                return Ok(Some(packet));
            }
            let Some(section) = read_section_async(reader).await? else {
                return Ok(None);
            };
            self.sections.push(section);
        }
    }

    fn take_next_packet(&mut self) -> anyhow::Result<Option<UdpPacket>> {
        loop {
            let Some(section) = self.sections.first() else {
                return Ok(None);
            };
            if !self.saw_type {
                if section == &GOB_TYPE_DEFINITION[1..13] {
                    self.sections.remove(0);
                    continue;
                }
                if section == &GOB_TYPE_DEFINITION[14..] {
                    self.sections.remove(0);
                    self.saw_type = true;
                    continue;
                }
            }
            let packet = decode_value(section)?;
            self.sections.remove(0);
            return Ok(Some(packet));
        }
    }
}

impl Default for AsyncUdpPacketDecoder {
    fn default() -> Self {
        Self::new()
    }
}

pub struct UdpPacketDecoder<R> {
    reader: R,
    saw_type: bool,
}

impl<R: Read> UdpPacketDecoder<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            saw_type: false,
        }
    }

    pub fn decode(&mut self) -> anyhow::Result<Option<UdpPacket>> {
        loop {
            let Some(section) = read_section(&mut self.reader)? else {
                return Ok(None);
            };
            if !self.saw_type {
                if section == GOB_TYPE_DEFINITION[1..13] {
                    continue;
                }
                if section == GOB_TYPE_DEFINITION[14..] {
                    self.saw_type = true;
                    continue;
                }
            }
            return decode_value(&section).map(Some);
        }
    }
}

fn encode_value(packet: &UdpPacket) -> anyhow::Result<Vec<u8>> {
    let mut body = Vec::new();
    write_unsigned(&mut body, GOB_VALUE_TYPE_ID)?;
    write_unsigned(&mut body, 1)?;
    write_gob_bytes(&mut body, packet.src.as_bytes())?;
    write_unsigned(&mut body, 1)?;
    write_gob_bytes(&mut body, &packet.payload)?;
    write_unsigned(&mut body, 0)?;
    Ok(body)
}

fn encode_section_bytes(packet: &UdpPacket) -> anyhow::Result<Vec<u8>> {
    let payload = encode_value(packet)?;
    let mut out = Vec::with_capacity(section_length_bytes(payload.len()).len() + payload.len());
    out.extend_from_slice(&section_length_bytes(payload.len()));
    out.extend_from_slice(&payload);
    Ok(out)
}

fn decode_value(input: &[u8]) -> anyhow::Result<UdpPacket> {
    let mut cursor = std::io::Cursor::new(input);
    let type_id = read_unsigned(&mut cursor)?;
    if type_id != GOB_VALUE_TYPE_ID {
        anyhow::bail!("unexpected UDP gob type id {type_id}");
    }
    let src_delta = read_unsigned(&mut cursor)?;
    if src_delta != 1 {
        anyhow::bail!("unexpected UDP gob src field delta {src_delta}");
    }
    let src = read_gob_bytes(&mut cursor)?;
    let payload_delta = read_unsigned(&mut cursor)?;
    if payload_delta != 1 {
        anyhow::bail!("unexpected UDP gob payload field delta {payload_delta}");
    }
    let payload = read_gob_bytes(&mut cursor)?;
    let end = read_unsigned(&mut cursor)?;
    if end != 0 {
        anyhow::bail!("unexpected UDP gob terminator {end}");
    }
    if cursor.position() as usize != input.len() {
        anyhow::bail!("trailing bytes in UDP gob packet");
    }
    Ok(UdpPacket {
        src: String::from_utf8(src)?,
        payload,
    })
}

fn section_length_bytes(len: usize) -> Vec<u8> {
    if len < 128 {
        return vec![len as u8];
    }
    let mut bytes = Vec::new();
    let mut n = len;
    while n > 0 {
        bytes.push((n & 0xff) as u8);
        n >>= 8;
    }
    bytes.reverse();
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.push(0u8.wrapping_sub(bytes.len() as u8));
    out.extend_from_slice(&bytes);
    out
}

fn read_section<R: Read>(reader: &mut R) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(len) = read_section_length(reader)? else {
        return Ok(None);
    };
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

async fn read_section_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(len) = read_section_length_async(reader).await? else {
        return Ok(None);
    };
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

fn read_section_length<R: Read>(reader: &mut R) -> anyhow::Result<Option<usize>> {
    let mut first = [0u8; 1];
    match reader.read(&mut first)? {
        0 => Ok(None),
        1 => Ok(Some(section_len_from_first(reader, first[0])?)),
        _ => unreachable!("single-byte buffer cannot read more than one byte"),
    }
}

async fn read_section_length_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> anyhow::Result<Option<usize>> {
    let mut first = [0u8; 1];
    match reader.read(&mut first).await? {
        0 => Ok(None),
        1 => {
            if first[0] < 128 {
                return Ok(Some(first[0] as usize));
            }
            let nbytes = (!first[0]).wrapping_add(1) as usize;
            let mut bytes = vec![0u8; nbytes];
            reader.read_exact(&mut bytes).await?;
            Ok(Some(bytes_to_usize(&bytes)?))
        }
        _ => unreachable!("single-byte buffer cannot read more than one byte"),
    }
}

fn section_len_from_first<R: Read>(reader: &mut R, first: u8) -> anyhow::Result<usize> {
    if first < 128 {
        return Ok(first as usize);
    }
    let nbytes = (!first).wrapping_add(1) as usize;
    let mut bytes = vec![0u8; nbytes];
    reader.read_exact(&mut bytes)?;
    bytes_to_usize(&bytes)
}

fn bytes_to_usize(bytes: &[u8]) -> anyhow::Result<usize> {
    bytes.iter().try_fold(0usize, |acc, b| {
        acc.checked_shl(8)
            .and_then(|n| n.checked_add(*b as usize))
            .ok_or_else(|| anyhow::anyhow!("gob section length overflows usize"))
    })
}

fn write_gob_bytes<W: Write>(writer: &mut W, bytes: &[u8]) -> anyhow::Result<()> {
    write_unsigned(writer, bytes.len() as u64)?;
    writer.write_all(bytes)?;
    Ok(())
}

fn read_gob_bytes<R: Read>(reader: &mut R) -> anyhow::Result<Vec<u8>> {
    let len = read_unsigned(reader)?;
    let len = usize::try_from(len).context("gob byte length overflows usize")?;
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write_unsigned<W: Write>(writer: &mut W, n: u64) -> anyhow::Result<()> {
    if n <= 0x7f {
        writer.write_all(&[n as u8])?;
        return Ok(());
    }
    let bytes = n.to_be_bytes();
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let payload = &bytes[first..];
    writer.write_all(&[0u8.wrapping_sub(payload.len() as u8)])?;
    writer.write_all(payload)?;
    Ok(())
}

fn read_unsigned<R: Read>(reader: &mut R) -> anyhow::Result<u64> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first)?;
    if first[0] < 128 {
        return Ok(first[0] as u64);
    }
    let nbytes = (!first[0]).wrapping_add(1) as usize;
    if nbytes > 8 {
        anyhow::bail!("gob unsigned integer is too large");
    }
    let mut bytes = vec![0u8; nbytes];
    reader.read_exact(&mut bytes)?;
    Ok(bytes.into_iter().fold(0u64, |acc, b| (acc << 8) | b as u64))
}

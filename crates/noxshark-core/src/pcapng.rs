use crate::{dissect::dissect, error::NoxSharkError, model::Packet};

const SECTION_HEADER: [u8; 4] = [10, 13, 13, 10];
const INTERFACE_DESCRIPTION: u32 = 1;
const SIMPLE_PACKET: u32 = 3;
const ENHANCED_PACKET: u32 = 6;
const OPTION_COMMENT: u16 = 1;

#[derive(Clone, Copy)]
enum ByteOrder {
    Little,
    Big,
}

#[derive(Clone, Copy)]
struct Interface {
    link_type: u16,
    timestamp_units: u64,
}

/// Reads bounded PCAPNG sections containing Ethernet Interface Description,
/// Simple Packet, and Enhanced Packet blocks. Unknown well-formed blocks are
/// skipped. Each new Section Header resets the interface table.
pub fn read_pcapng(bytes: &[u8]) -> Result<Vec<Packet>, NoxSharkError> {
    let mut offset = 0;
    let mut order = None;
    let mut interfaces = Vec::new();
    let mut packets = Vec::new();
    while offset < bytes.len() {
        if bytes.len() - offset < 12 {
            return Err(NoxSharkError::InvalidCapture(
                "PCAPNG block header is truncated".into(),
            ));
        }
        if bytes[offset..offset + 4] == SECTION_HEADER {
            let section_order = match bytes.get(offset + 8..offset + 12) {
                Some([0x4d, 0x3c, 0x2b, 0x1a]) => ByteOrder::Little,
                Some([0x1a, 0x2b, 0x3c, 0x4d]) => ByteOrder::Big,
                _ => {
                    return Err(NoxSharkError::InvalidCapture(
                        "PCAPNG section byte-order magic is invalid".into(),
                    ));
                }
            };
            let block_len = read_u32(&bytes[offset + 4..offset + 8], section_order)? as usize;
            validate_block(bytes, offset, block_len, section_order)?;
            if block_len < 28 {
                return Err(NoxSharkError::InvalidCapture(
                    "PCAPNG section header is truncated".into(),
                ));
            }
            order = Some(section_order);
            interfaces.clear();
            offset += block_len;
            continue;
        }
        let Some(order) = order else {
            return Err(NoxSharkError::InvalidCapture(
                "PCAPNG data appears before a section header".into(),
            ));
        };
        let block_type = read_u32(&bytes[offset..offset + 4], order)?;
        let block_len = read_u32(&bytes[offset + 4..offset + 8], order)? as usize;
        validate_block(bytes, offset, block_len, order)?;
        let body = &bytes[offset + 8..offset + block_len - 4];
        match block_type {
            INTERFACE_DESCRIPTION => {
                if body.len() < 8 {
                    return Err(NoxSharkError::InvalidCapture(
                        "PCAPNG interface block is truncated".into(),
                    ));
                }
                interfaces.push(Interface {
                    link_type: read_u16(&body[..2], order)?,
                    timestamp_units: pcapng_timestamp_units(&body[8..], order).unwrap_or(1_000_000),
                });
            }
            ENHANCED_PACKET => {
                if body.len() < 20 {
                    return Err(NoxSharkError::InvalidCapture(
                        "PCAPNG enhanced packet block is truncated".into(),
                    ));
                }
                let interface_index = read_u32(&body[..4], order)? as usize;
                let interface = interfaces.get(interface_index).ok_or_else(|| {
                    NoxSharkError::InvalidCapture(
                        "PCAPNG packet references an unknown interface".into(),
                    )
                })?;
                ensure_ethernet(interface.link_type)?;
                let timestamp = (u64::from(read_u32(&body[4..8], order)?) << 32)
                    | u64::from(read_u32(&body[8..12], order)?);
                let captured_len = read_u32(&body[12..16], order)? as usize;
                let data_end = 20_usize.checked_add(captured_len).ok_or_else(|| {
                    NoxSharkError::InvalidCapture("PCAPNG packet length overflows".into())
                })?;
                let data =
                    body.get(20..data_end)
                        .ok_or_else(|| NoxSharkError::TruncatedPacket {
                            packet: packets.len() + 1,
                        })?;
                let padded_end = data_end.checked_add(3).map(|end| end & !3).ok_or_else(|| {
                    NoxSharkError::InvalidCapture("PCAPNG packet padding overflows".into())
                })?;
                let options = body.get(padded_end..).ok_or_else(|| {
                    NoxSharkError::InvalidCapture("PCAPNG packet padding is truncated".into())
                })?;
                let mut packet = dissect(
                    packets.len() + 1,
                    timestamp.saturating_mul(1_000_000) / interface.timestamp_units,
                    data.to_vec(),
                );
                packet.capture_comment = pcapng_comment(options, order);
                packets.push(packet);
            }
            SIMPLE_PACKET => {
                if body.len() < 4 {
                    return Err(NoxSharkError::InvalidCapture(
                        "PCAPNG simple packet block is truncated".into(),
                    ));
                }
                let interface = interfaces.first().ok_or_else(|| {
                    NoxSharkError::InvalidCapture("PCAPNG simple packet has no interface".into())
                })?;
                ensure_ethernet(interface.link_type)?;
                let original_len = read_u32(&body[..4], order)? as usize;
                let data_len = original_len.min(body.len() - 4);
                packets.push(dissect(
                    packets.len() + 1,
                    0,
                    body[4..4 + data_len].to_vec(),
                ));
            }
            _ => {}
        }
        offset += block_len;
    }
    if order.is_none() {
        return Err(NoxSharkError::InvalidCapture(
            "PCAPNG section header missing".into(),
        ));
    }
    Ok(packets)
}

fn pcapng_comment(options: &[u8], order: ByteOrder) -> Option<String> {
    let mut offset = 0;
    while offset + 4 <= options.len() {
        let code = read_u16(&options[offset..], order).ok()?;
        let length = usize::from(read_u16(&options[offset + 2..], order).ok()?);
        offset += 4;
        let value = options.get(offset..offset + length)?;
        offset = offset.checked_add((length + 3) & !3)?;
        if code == 0 {
            break;
        }
        if code == OPTION_COMMENT {
            return std::str::from_utf8(value)
                .ok()
                .map(str::trim)
                .filter(|comment| !comment.is_empty())
                .map(str::to_owned);
        }
    }
    None
}

fn ensure_ethernet(link_type: u16) -> Result<(), NoxSharkError> {
    if link_type == 1 {
        Ok(())
    } else {
        Err(NoxSharkError::UnsupportedCapture(
            "only Ethernet PCAPNG interfaces are supported".into(),
        ))
    }
}

fn validate_block(
    bytes: &[u8],
    offset: usize,
    block_len: usize,
    order: ByteOrder,
) -> Result<(), NoxSharkError> {
    if block_len < 12 || block_len % 4 != 0 || block_len > bytes.len() - offset {
        return Err(NoxSharkError::InvalidCapture(
            "invalid PCAPNG block length".into(),
        ));
    }
    let trailer = read_u32(&bytes[offset + block_len - 4..offset + block_len], order)? as usize;
    if trailer != block_len {
        return Err(NoxSharkError::InvalidCapture(
            "PCAPNG block length trailer does not match".into(),
        ));
    }
    Ok(())
}

fn read_u16(bytes: &[u8], order: ByteOrder) -> Result<u16, NoxSharkError> {
    let value: [u8; 2] = bytes
        .get(..2)
        .ok_or_else(|| NoxSharkError::InvalidCapture("truncated PCAPNG integer".into()))?
        .try_into()
        .expect("slice length checked");
    Ok(match order {
        ByteOrder::Little => u16::from_le_bytes(value),
        ByteOrder::Big => u16::from_be_bytes(value),
    })
}

fn read_u32(bytes: &[u8], order: ByteOrder) -> Result<u32, NoxSharkError> {
    let value: [u8; 4] = bytes
        .get(..4)
        .ok_or_else(|| NoxSharkError::InvalidCapture("truncated PCAPNG integer".into()))?
        .try_into()
        .expect("slice length checked");
    Ok(match order {
        ByteOrder::Little => u32::from_le_bytes(value),
        ByteOrder::Big => u32::from_be_bytes(value),
    })
}

fn pcapng_timestamp_units(options: &[u8], order: ByteOrder) -> Option<u64> {
    let mut offset = 0;
    while offset + 4 <= options.len() {
        let code = read_u16(&options[offset..], order).ok()?;
        let length = usize::from(read_u16(&options[offset + 2..], order).ok()?);
        offset += 4;
        let value = options.get(offset..offset + length)?;
        offset = offset.checked_add((length + 3) & !3)?;
        if code == 0 {
            break;
        }
        if code == 9 && value.len() == 1 {
            let resolution = value[0];
            return if resolution & 0x80 == 0 {
                10_u64.checked_pow(u32::from(resolution))
            } else {
                2_u64.checked_pow(u32::from(resolution & 0x7f))
            };
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{OPTION_COMMENT, read_pcapng};

    fn push_section(bytes: &mut Vec<u8>, big_endian: bool) {
        let u32_bytes = |value: u32| {
            if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        };
        let u16_bytes = |value: u16| {
            if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        };
        bytes.extend_from_slice(&[10, 13, 13, 10]);
        bytes.extend_from_slice(&u32_bytes(28));
        bytes.extend_from_slice(if big_endian {
            &[0x1a, 0x2b, 0x3c, 0x4d]
        } else {
            &[0x4d, 0x3c, 0x2b, 0x1a]
        });
        bytes.extend_from_slice(&u16_bytes(1));
        bytes.extend_from_slice(&u16_bytes(0));
        bytes.extend_from_slice(&if big_endian {
            (-1_i64).to_be_bytes()
        } else {
            (-1_i64).to_le_bytes()
        });
        bytes.extend_from_slice(&u32_bytes(28));
    }

    #[test]
    fn reads_empty_little_endian_section() {
        let mut bytes = Vec::new();
        push_section(&mut bytes, false);
        assert_eq!(read_pcapng(&bytes).expect("valid section").len(), 0);
    }

    #[test]
    fn reads_empty_big_endian_section() {
        let mut bytes = Vec::new();
        push_section(&mut bytes, true);
        assert_eq!(read_pcapng(&bytes).expect("valid section").len(), 0);
    }

    #[test]
    fn reads_ethernet_simple_packet_block() {
        let mut bytes = Vec::new();
        push_section(&mut bytes, false);
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&20_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&65_535_u32.to_le_bytes());
        bytes.extend_from_slice(&20_u32.to_le_bytes());
        let frame = vec![0_u8; 14];
        bytes.extend_from_slice(&3_u32.to_le_bytes());
        bytes.extend_from_slice(&32_u32.to_le_bytes());
        bytes.extend_from_slice(&14_u32.to_le_bytes());
        bytes.extend_from_slice(&frame);
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&32_u32.to_le_bytes());
        let packets = read_pcapng(&bytes).expect("valid simple packet");
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].bytes.len(), 14);
    }

    #[test]
    fn preserves_enhanced_packet_comment() {
        let mut bytes = Vec::new();
        push_section(&mut bytes, false);
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&20_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&65_535_u32.to_le_bytes());
        bytes.extend_from_slice(&20_u32.to_le_bytes());

        let frame = vec![0_u8; 14];
        let comment = b"resolved by gateway";
        let option_len = 4 + ((comment.len() + 3) & !3);
        let block_len = 8 + 20 + 16 + option_len + 4 + 4;
        bytes.extend_from_slice(&6_u32.to_le_bytes());
        bytes.extend_from_slice(&(block_len as u32).to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&14_u32.to_le_bytes());
        bytes.extend_from_slice(&14_u32.to_le_bytes());
        bytes.extend_from_slice(&frame);
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&OPTION_COMMENT.to_le_bytes());
        bytes.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        bytes.extend_from_slice(comment);
        bytes.extend(std::iter::repeat_n(0, (4 - comment.len() % 4) % 4));
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u16.to_le_bytes());
        bytes.extend_from_slice(&(block_len as u32).to_le_bytes());

        let packets = read_pcapng(&bytes).expect("valid enhanced packet");
        assert_eq!(
            packets[0].capture_comment.as_deref(),
            Some("resolved by gateway")
        );
    }
}

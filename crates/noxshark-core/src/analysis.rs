//! Capture-wide endpoint, directional-flow, and bidirectional-conversation summaries.

use crate::Packet;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointSummary {
    pub address: String,
    pub packets: usize,
    pub bytes: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationSummary {
    pub source: String,
    pub source_port: Option<u16>,
    pub destination: String,
    pub destination_port: Option<u16>,
    pub protocol: String,
    pub packets: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidirectionalConversationSummary {
    pub endpoint_a: String,
    pub endpoint_a_port: Option<u16>,
    pub endpoint_b: String,
    pub endpoint_b_port: Option<u16>,
    pub protocol: String,
    pub packets: usize,
    pub bytes: u64,
    pub observed_directions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHandshakeTiming {
    pub client: String,
    pub client_port: u16,
    pub server: String,
    pub server_port: u16,
    pub syn_packet: usize,
    pub syn_ack_packet: usize,
    pub rtt_micros: u64,
}

#[must_use]
pub fn endpoints(packets: &[Packet]) -> Vec<EndpointSummary> {
    let mut values: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    for packet in packets {
        for address in [&packet.summary.source, &packet.summary.destination] {
            if address != "—" {
                let item = values.entry(address.clone()).or_default();
                item.0 += 1;
                item.1 += u64::from(packet.captured_len);
            }
        }
    }
    values
        .into_iter()
        .map(|(address, (packets, bytes))| EndpointSummary {
            address,
            packets,
            bytes,
        })
        .collect()
}

#[must_use]
pub fn conversations(packets: &[Packet]) -> Vec<ConversationSummary> {
    let mut values: BTreeMap<(String, Option<u16>, String, Option<u16>, String), (usize, u64)> =
        BTreeMap::new();
    for packet in packets {
        let key = (
            packet.summary.source.clone(),
            packet.summary.source_port,
            packet.summary.destination.clone(),
            packet.summary.destination_port,
            packet.summary.protocol.label().into(),
        );
        let item = values.entry(key).or_default();
        item.0 += 1;
        item.1 += u64::from(packet.captured_len);
    }
    values
        .into_iter()
        .map(
            |((source, source_port, destination, destination_port, protocol), (packets, bytes))| {
                ConversationSummary {
                    source,
                    source_port,
                    destination,
                    destination_port,
                    protocol,
                    packets,
                    bytes,
                }
            },
        )
        .collect()
}

/// Groups the same endpoints regardless of observed direction while retaining
/// endpoint-port identity for TCP and UDP flows.
#[must_use]
pub fn bidirectional_conversations(packets: &[Packet]) -> Vec<BidirectionalConversationSummary> {
    type Endpoint = (String, Option<u16>);
    type Value = (usize, u64, bool, bool);
    let mut values: BTreeMap<(Endpoint, Endpoint, String), Value> = BTreeMap::new();
    for packet in packets {
        let source = (packet.summary.source.clone(), packet.summary.source_port);
        let destination = (
            packet.summary.destination.clone(),
            packet.summary.destination_port,
        );
        let (endpoint_a, endpoint_b, forward) = if source <= destination {
            (source, destination, true)
        } else {
            (destination, source, false)
        };
        let item = values
            .entry((
                endpoint_a,
                endpoint_b,
                packet.summary.protocol.label().into(),
            ))
            .or_default();
        item.0 += 1;
        item.1 += u64::from(packet.captured_len);
        if forward {
            item.2 = true;
        } else {
            item.3 = true;
        }
    }
    values
        .into_iter()
        .map(
            |((endpoint_a, endpoint_b, protocol), (packets, bytes, forward, reverse))| {
                BidirectionalConversationSummary {
                    endpoint_a: endpoint_a.0,
                    endpoint_a_port: endpoint_a.1,
                    endpoint_b: endpoint_b.0,
                    endpoint_b_port: endpoint_b.1,
                    protocol,
                    packets,
                    bytes,
                    observed_directions: usize::from(forward) + usize::from(reverse),
                }
            },
        )
        .collect()
}

/// Measures observed TCP SYN to SYN/ACK elapsed time for complete handshakes.
/// It is a connection-establishment metric, not application response timing.
#[must_use]
pub fn tcp_handshake_timings(packets: &[Packet]) -> Vec<TcpHandshakeTiming> {
    type Flow = (String, u16, String, u16);
    let mut syns: BTreeMap<Flow, (usize, u64)> = BTreeMap::new();
    let mut timings = Vec::new();
    for packet in packets {
        let (Some(tcp), Some(source_port), Some(destination_port)) = (
            packet.tcp.as_ref(),
            packet.summary.source_port,
            packet.summary.destination_port,
        ) else {
            continue;
        };
        let syn = tcp.flags.contains(&"SYN");
        let ack = tcp.flags.contains(&"ACK");
        if syn && !ack {
            syns.entry((
                packet.summary.source.clone(),
                source_port,
                packet.summary.destination.clone(),
                destination_port,
            ))
            .or_insert((packet.number, packet.timestamp_micros));
            continue;
        }
        if syn && ack {
            let reverse = (
                packet.summary.destination.clone(),
                destination_port,
                packet.summary.source.clone(),
                source_port,
            );
            if let Some((syn_packet, syn_timestamp)) = syns.remove(&reverse) {
                timings.push(TcpHandshakeTiming {
                    client: reverse.0,
                    client_port: reverse.1,
                    server: reverse.2,
                    server_port: reverse.3,
                    syn_packet,
                    syn_ack_packet: packet.number,
                    rtt_micros: packet.timestamp_micros.saturating_sub(syn_timestamp),
                });
            }
        }
    }
    timings.sort_by_key(|timing| timing.syn_packet);
    timings
}

#[cfg(test)]
mod tests {
    use super::{bidirectional_conversations, conversations, endpoints, tcp_handshake_timings};
    use crate::dissect::dissect;

    #[test]
    fn groups_endpoints_and_conversations() {
        let mut bytes = vec![0; 14 + 20 + 8];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[23] = 17;
        bytes[26..30].copy_from_slice(&[192, 0, 2, 1]);
        bytes[30..34].copy_from_slice(&[198, 51, 100, 2]);
        let packet = dissect(1, 0, bytes);
        assert_eq!(endpoints(&[packet.clone()]).len(), 2);
        assert_eq!(conversations(&[packet]).len(), 1);
    }

    #[test]
    fn merges_reverse_packets_into_a_bidirectional_conversation() {
        let make_packet = |number,
                           source: [u8; 4],
                           source_port: u16,
                           destination: [u8; 4],
                           destination_port: u16| {
            let mut bytes = vec![0; 14 + 20 + 20];
            bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
            bytes[14] = 0x45;
            bytes[23] = 6;
            bytes[26..30].copy_from_slice(&source);
            bytes[30..34].copy_from_slice(&destination);
            bytes[34..36].copy_from_slice(&source_port.to_be_bytes());
            bytes[36..38].copy_from_slice(&destination_port.to_be_bytes());
            bytes[46] = 0x50;
            dissect(number, 0, bytes)
        };
        let forward = make_packet(1, [192, 0, 2, 1], 1234, [198, 51, 100, 2], 443);
        let reverse = make_packet(2, [198, 51, 100, 2], 443, [192, 0, 2, 1], 1234);
        let values = bidirectional_conversations(&[forward, reverse]);
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].packets, 2);
        assert_eq!(values[0].observed_directions, 2);
    }

    #[test]
    fn measures_tcp_syn_to_syn_ack_rtt() {
        let make_packet = |number,
                           timestamp,
                           source: [u8; 4],
                           source_port: u16,
                           destination: [u8; 4],
                           destination_port: u16,
                           flags| {
            let mut bytes = vec![0; 14 + 20 + 20];
            bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
            bytes[14] = 0x45;
            bytes[23] = 6;
            bytes[26..30].copy_from_slice(&source);
            bytes[30..34].copy_from_slice(&destination);
            bytes[34..36].copy_from_slice(&source_port.to_be_bytes());
            bytes[36..38].copy_from_slice(&destination_port.to_be_bytes());
            bytes[46] = 0x50;
            bytes[47] = flags;
            dissect(number, timestamp, bytes)
        };
        let syn = make_packet(
            1,
            1_000_000,
            [192, 0, 2, 1],
            1234,
            [198, 51, 100, 2],
            443,
            0x02,
        );
        let syn_ack = make_packet(
            2,
            1_023_000,
            [198, 51, 100, 2],
            443,
            [192, 0, 2, 1],
            1234,
            0x12,
        );
        let timings = tcp_handshake_timings(&[syn, syn_ack]);
        assert_eq!(timings.len(), 1);
        assert_eq!(timings[0].rtt_micros, 23_000);
    }
}

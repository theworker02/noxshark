//! Capture-wide diagnostics for issues that deserve analyst attention.

use crate::{Packet, Protocol, reassemble_tcp_streams};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExpertSeverity {
    Note,
    Warning,
}

impl ExpertSeverity {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Note => "Note",
            Self::Warning => "Warning",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpertInfo {
    pub packet_number: usize,
    pub severity: ExpertSeverity,
    pub category: &'static str,
    pub summary: String,
    pub details: String,
}

/// Builds bounded, evidence-based diagnostics from decoded packet metadata.
#[must_use]
pub fn expert_info(packets: &[Packet]) -> Vec<ExpertInfo> {
    let mut values = Vec::new();
    for packet in packets {
        if packet.protocols.contains(&Protocol::Unknown) {
            values.push(ExpertInfo {
                packet_number: packet.number,
                severity: ExpertSeverity::Note,
                category: "Dissection",
                summary: "Undecoded payload remains".into(),
                details: "NoxShark retained the frame bytes but does not currently include a dissector for part of this protocol stack.".into(),
            });
        }
        if let Some(tcp) = &packet.tcp {
            let syn = tcp.flags.contains(&"SYN");
            let fin = tcp.flags.contains(&"FIN");
            if syn && fin {
                values.push(ExpertInfo {
                    packet_number: packet.number,
                    severity: ExpertSeverity::Warning,
                    category: "TCP",
                    summary: "TCP SYN and FIN are both set".into(),
                    details: "This uncommon flag combination can indicate malformed traffic or a deliberate probe.".into(),
                });
            }
        }
        if let Some(dns) = &packet.dns
            && dns.is_response
            && dns.response_code != "NoError"
        {
            values.push(ExpertInfo {
                packet_number: packet.number,
                severity: ExpertSeverity::Warning,
                category: "DNS",
                summary: format!("DNS response: {}", dns.response_code),
                details: "The DNS server returned a non-success response code.".into(),
            });
        }
    }
    for stream in reassemble_tcp_streams(packets) {
        if stream.gap_count > 0 {
            let packet_number = stream.packet_numbers.first().copied().unwrap_or_default();
            values.push(ExpertInfo {
                packet_number,
                severity: ExpertSeverity::Warning,
                category: "TCP reassembly",
                summary: format!("{} gap(s) in TCP payload", stream.gap_count),
                details: format!(
                    "{}:{} → {}:{} has missing sequence ranges; its reconstructed payload omits those bytes.",
                    stream.key.source,
                    stream.key.source_port,
                    stream.key.destination,
                    stream.key.destination_port
                ),
            });
        }
    }
    values.sort_by_key(|entry| (entry.packet_number, entry.severity));
    values
}

#[cfg(test)]
mod tests {
    use super::{ExpertSeverity, expert_info};
    use crate::dissect::dissect;

    #[test]
    fn reports_unusual_tcp_flags() {
        let mut bytes = vec![0; 14 + 20 + 20];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[23] = 6;
        bytes[46] = 0x50;
        bytes[47] = 0x03;
        let diagnostics = expert_info(&[dissect(1, 0, bytes)]);
        assert!(
            diagnostics
                .iter()
                .any(|entry| entry.severity == ExpertSeverity::Warning)
        );
    }
}

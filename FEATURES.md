# NoxShark feature matrix

This matrix separates implemented, test-backed behavior from planned compatibility work. It is intentionally narrower than Wireshark.

| Capability | Current status | Notes |
| --- | --- | --- |
| Open captures | Implemented subset | Ethernet classic PCAP plus big-/little-endian PCAPNG with Interface Description, Enhanced Packet comments, Simple Packet, and Name Resolution endpoint labels. Parsing is bounded and offline. |
| Packet dissection | Implemented subset | Ethernet, VLAN/QinQ, ARP, IPv4/IPv6, ICMP, TCP/UDP, DNS with bounded A/AAAA/CNAME/MX/TXT previews, DHCPv4, HTTP/1, and TLS metadata. |
| Display filters | Implemented subset | Protocols, addresses, ports, text, boolean grouping, parentheses, focused numeric fields, and explicitly saved local presets. |
| Protocol tree | Implemented subset | The inspector groups typed Frame, Network, Transport, DNS, and decoded-layer fields. Broader protocol-field coverage is planned. |
| Follow TCP stream | Implemented subset | Direction-specific, bounded reassembly with retransmission de-duplication and gap reporting. No decryption. |
| Statistics | Implemented subset | Capture totals, endpoint summaries, port-aware directional or bidirectional conversations, and observed TCP handshake elapsed time. |
| Expert information | Implemented subset | DNS error responses, SYN+FIN, undecoded payload, and TCP reassembly gaps. |
| Export | Implemented subset | CSV, classic-PCAP for current filter results, selected frame bytes, and CLI table/CSV/JSON/summary. |
| Live capture | Not enabled | A Windows Npcap boundary exists, but the desktop intentionally does not activate it yet. |
| TLS decryption | Not implemented | NoxShark never bypasses encryption. |
| Third-party dissector plugins | Not implemented | Future extension points will be versioned and sandbox-conscious. |

For milestones and design constraints, read [docs/PARITY_PLAN.md](docs/PARITY_PLAN.md) and [SECURITY.md](SECURITY.md).

# Rust rewrite parity plan

NoxShark's objective is a clean-room Rust implementation of the major capabilities people rely on in a full packet analyzer. This is a product and engineering plan, not a claim that feature parity already exists.

| System | Current Rust status | Next implementation boundary |
| --- | --- | --- |
| Offline capture readers | Classic PCAP; big-/little-endian PCAPNG sections; Interface Description, Enhanced Packet blocks with bounded comments, Simple Packet blocks, and capture-provided Name Resolution endpoint labels; microsecond/nanosecond timestamps; PCAPNG interface timestamp options | Additional PCAPNG blocks, link types, and interoperability fixtures |
| Dissection | Ethernet, VLAN/QinQ, ARP, IPv4/IPv6, ICMP, TCP/UDP, DNS, DHCPv4, HTTP/1, TLS metadata | Modular protocol registry, IPv4 options, deeper IPv6 options, DNS answers, TLS certificate metadata |
| Display filtering | Protocol, address, port, text, bare protocol terms, boolean grouping, numeric comparison for a focused frame/TCP/DNS field set, and explicit local saved filters | Ranges and richer parser diagnostics |
| Capture filtering | Validated offline filter grammar | Permissioned native adapter that compiles only approved filters for Npcap/libpcap |
| Analysis | Protocol totals, endpoint summaries, port-aware directional/bidirectional conversations, observed TCP handshake timing, TCP metadata, bounded direction-specific stream reconstruction, DNS/DHCP/TLS inspection, and evidence-based expert diagnostics | Application/service response timing |
| Desktop UI | Native packet table, filter bar with local saved filters and inline errors, keyboard open/filter/frame navigation, statistics, typed protocol tree, bounded hex preview, marked frames, follow-stream, endpoints, conversations, and expert information | Byte-range selection, saved views, preferences |
| Command line and export | Headless PCAP/PCAPNG inspection with table, JSON, and CSV output; desktop CSV, filtered classic-PCAP, and selected-frame byte export | Reports, richer export schema, and batch operation |
| Extensibility | Built-in dissector descriptor registry and typed packet-field projection | Versioned Rust dissector traits and restricted plugin process boundary |
| Live capture | Windows Npcap presence detection only; no DLL loading or capture | Windows-first Npcap adapter with explicit interface selection and user approval |

## Engineering rules

1. Every migration milestone must add parser fixtures or regression tests.
2. Protocol handling remains bounded and non-executing: captures are data, never instructions.
3. Privileged capture and file parsing stay separate crates or processes.
4. New support is documented as a supported subset until interoperability tests prove broader coverage.
5. Compatibility goals guide behavior, but implementation, UI, assets, and branding remain original.

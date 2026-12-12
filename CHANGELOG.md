# Changelog

## Unreleased

- Added bounded PCAPNG Name Resolution Block support, preserving capture-provided IPv4/IPv6 endpoint labels in the packet table and inspector without live lookup.
- Expanded PCAPNG compatibility with big-/little-endian sections, Enhanced Packet and Simple Packet blocks, and interface timestamp-resolution options.
- Added bounded PCAPNG Enhanced Packet comment preservation and desktop inspector visibility.
- Added bounded TCP option inspection for MSS, window scaling, SACK permission, and timestamps.
- Added bounded DNS answer previews and corrected expert diagnostics so ordinary successful DNS replies do not produce warnings.
- Added port-aware directional and bidirectional conversation summaries plus observed TCP SYN-to-SYN/ACK timing.
- Added local-only saved display filters and keyboard shortcuts for opening captures, focusing filters, and selecting frames.
- Improved desktop filter feedback with a visible parse-error message and direct frame navigation.
- Added sortable packet-list columns for number, timestamp, endpoints, protocol, and captured length.
- Added parser-safety test guidance and refreshed the real desktop screenshot.
- Added bounded 802.1Q and QinQ VLAN decapsulation.
- Added TCP sequence number, acknowledgement number, flags, and payload-length metadata to the inspector.
- Added composable display filters using `and`, `or`, and `not`.
- Improved the project README with the NoxShark mark, product positioning, verified scope, and attribution.
- Added classic PCAP nanosecond timestamp handling and bounded IPv6 extension-header traversal.
- Added DHCPv4 message, hostname, and requested-address inspection plus DNS response status and answer counts.
- Added an explicit Rust rewrite parity matrix to keep future compatibility work measurable and honest.
- Added a dependency-free CLI for filtered table, JSON, and CSV exports, plus typed packet-field projection and built-in dissector descriptors.
- Added bounded offline TCP stream reconstruction with retransmission de-duplication and gap reporting.
- Added a Windows Npcap availability boundary that never loads a DLL or opens a capture interface.
- Added a Windows-only Rust Npcap adapter crate that enumerates interfaces and runs approved BPF capture on a dedicated thread when the Npcap SDK is installed.
- Added PCAPNG interface timestamp-resolution handling and reusable endpoint/conversation analysis primitives.
- Added a CLI summary mode for capture totals, endpoints, conversations, and protocol counts.
- Added tested endpoint/conversation grouping and a top-endpoints surface in the desktop analysis sidebar.
- Documented the Rust workspace organization alongside the responsibilities expected in a mature packet-analysis project.
- Added contributor guidance, capture-fixture policy, and repository ignore rules for local capture data and build artifacts.

## 0.1.0 — Foundation

- Created original NoxShark branding and native Rust desktop shell.
- Added dependency-free parsing for Ethernet PCAP and little-endian PCAPNG captures.
- Added IPv4, IPv6, TCP, UDP, DNS question, and TLS record / ClientHello SNI inspection.
- Added validated capture filters, display filters, capture statistics, and regression tests.
- Defined explicit security and future live-capture boundaries.
- Added ARP, ICMP/ICMPv6, and HTTP/1 header inspection with desktop statistics and metadata views.

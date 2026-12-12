<div align="center">
  <img src="assets/noxshark-mark.svg" width="144" alt="NoxShark original mark" />

  # NoxShark

  **A Rust-native packet analysis engine and desktop inspector.**

  _An original clean-room rewrite inspired by the workflow of Wireshark._

  [![Rust](https://img.shields.io/badge/Rust-1.85%2B-dea584?logo=rust&logoColor=white)](https://www.rust-lang.org/)
  [![License](https://img.shields.io/badge/License-GPL--2.0--or--later-5366d9)](COPYING)
  [![Status](https://img.shields.io/badge/Status-early%20foundation-8bb2ff)](docs/PARITY_PLAN.md)
  [![Offline first](https://img.shields.io/badge/Analysis-offline--first-111827)](SECURITY.md)
</div>

## What it is

NoxShark is a new packet-analysis application written in Rust. It preserves the familiar goals of a desktop network inspector—open capture files, dissect packets, filter results, and inspect protocol details—while using an original codebase, visual identity, and user interface.

It is **not** a Wireshark mirror or a copy of Wireshark source code. This repository remains a GitHub fork to preserve the upstream relationship and its GPL-2.0-or-later licensing context; NoxShark's active implementation is independently authored in Rust.

## Why NoxShark

- **Local by default.** Capture files are selected explicitly and analyzed on the device.
- **Rust from the parser outward.** The active implementation is native Rust, with bounded parsing and no shell execution path.
- **Honest capability boundary.** Supported behavior, upcoming parity work, and intentionally unavailable live capture are documented separately.

## Architecture at a glance

```mermaid
flowchart LR
    Input[PCAP / PCAPNG\nuser-selected file] --> Core[noxshark-core\nbounded readers, dissectors, filters]
    Core --> Analysis[analysis\nstreams · endpoints · expert info]
    Core --> CLI[noxshark-cli\ntable · CSV · JSON · summary]
    Analysis --> Desktop[noxshark-desktop\npacket list · inspector · exports]
    Capture[noxshark-capture-npcap\nWindows adapter boundary] -. explicit approval .-> Desktop
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for module responsibilities and [FEATURES.md](FEATURES.md) for a precise implementation matrix.

## Current capability

| Area | Implemented today |
| --- | --- |
| Desktop | Native Rust GUI with keyboard-first open/filter/frame navigation, sortable packet columns, quick protocol filters, filter-aware endpoint and conversation views, an expandable typed protocol tree, and a copyable packet hex preview |
| Capture files | Bounded parsing for classic Ethernet PCAP and big-/little-endian PCAPNG sections, including Interface Description, Enhanced Packet comments, Simple Packet, Name Resolution endpoint labels, and per-interface timestamp-resolution options |
| Protocols | Ethernet with 802.1Q / QinQ VLAN tags, ARP, IPv4, IPv6, ICMP, TCP, UDP, DNS with bounded answer previews, DHCPv4, HTTP/1, and TLS records |
| Inspection | TCP sequence / acknowledgement numbers, window size, flags, bounded common options, and payload lengths; DNS response status and answers; DHCP message / hostname metadata; HTTP headers; TLS record and ClientHello SNI metadata; marked packets, relative timestamps, protocol cues, and details / hex inspector tabs |
| Streams | Bounded, direction-specific offline TCP payload reconstruction with retransmission de-duplication and gap reporting, plus a desktop Follow TCP Stream dialog with copyable hex and UTF-8-safe payload preview |
| Analysis | Endpoint summaries, port-aware directional and bidirectional conversations, observed TCP SYN→SYN/ACK timing, and expert diagnostics for non-success DNS, unusual TCP flags, undecoded payload, and TCP reassembly gaps |
| Export | Desktop CSV and classic-PCAP export of the current display-filter result, plus selected-frame binary export; CLI table, CSV, JSON, and summary formats |
| Filtering | Display filters for protocol, address, port, and text; familiar bare protocol terms such as `dns` and `tls`; boolean grouping; focused numeric comparisons; and explicitly saved local filter presets |
| TLS | Record metadata and ClientHello SNI recognition—no decryption or encryption bypassing |

## Desktop interface

The native desktop app uses a focused three-pane workflow: capture and display controls at the top, capture-wide analysis at left, packets in the center, and a packet inspector at the bottom. The first-run screen makes the local-only workflow explicit instead of presenting an empty packet table.

Core keyboard access is built in: `Ctrl+O` opens a capture, `Ctrl+F` focuses the display filter, and `Ctrl+G` focuses frame navigation. Invalid display filters are shown directly below the toolbar rather than silently producing an empty view.

![NoxShark desktop first-run screen](docs/screenshots/desktop-empty.png)

## Run locally

Prerequisite: a current stable [Rust toolchain](https://www.rust-lang.org/tools/install).

```powershell
cargo run -p noxshark-desktop
```

## Command-line inspection and export

The Rust workspace also includes a headless reader for reproducible inspection and simple exports:

```powershell
cargo run -p noxshark-cli -- capture.pcap --filter "protocol == DNS" --format json
```

Supported formats are `table`, `csv`, `json`, and `summary`; `--summary` is a shorthand for capture-wide protocol, endpoint, and conversation totals. The CLI reads only the explicitly supplied capture file.

## Verify

```powershell
cargo fmt --all -- --check
cargo test --workspace --exclude noxshark-capture-npcap
cargo check --workspace
```

The Npcap adapter requires the Windows Npcap SDK (`wpcap.lib`) and is excluded from the ordinary test command when that SDK is absent. See [docs/TESTING.md](docs/TESTING.md) for parser-safety coverage and local verification details.

## Project status

NoxShark is an early, working foundation—not a feature-complete replacement for Wireshark. Live capture, complete TLS extension coverage, broad capture-format/link-layer support, and controlled decryption-key support remain future work.

Live capture will require a platform-specific, permissioned adapter such as Npcap or libpcap. NoxShark will not expose arbitrary shell execution or accept unvalidated BPF input.

On Windows, NoxShark detects whether Npcap is present but deliberately leaves the capture button disabled until a reviewed native backend is implemented. Detection does not load a DLL, open an interface, or capture traffic.

The Rust Npcap adapter is now available as an isolated crate. It requires the Npcap runtime and SDK to link on Windows; see [docs/LIVE_CAPTURE.md](docs/LIVE_CAPTURE.md). Desktop capture controls will be enabled after the explicit interface-selection flow is connected.

## Project organization

The workspace separates capture-file readers, dissectors, filters, analysis models, and the desktop UI. See [docs/ORGANIZATION.md](docs/ORGANIZATION.md) for the clean-room structure comparison and growth boundaries.

The full rewrite program is tracked in [docs/PARITY_PLAN.md](docs/PARITY_PLAN.md). It marks implemented Rust capabilities separately from planned parity work.

For an analyst-workflow comparison with the upstream project, including current local-first and keyboard-access boundaries, see [docs/WIRESHARK_COMPARISON.md](docs/WIRESHARK_COMPARISON.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local development checks, parser safety requirements, and capture-fixture policy.

## Identity and attribution

The NoxShark name, mark, UI, and Rust implementation are original. Wireshark is a trademark of the Wireshark Foundation; NoxShark is not affiliated with or endorsed by the Wireshark Foundation. See [NOTICE.md](NOTICE.md) and [COPYING](COPYING) for licensing and attribution information.

# Clean-room workflow comparison

NoxShark is compared against the practical workflow categories of Wireshark so that its Rust rewrite work stays measurable. This is a capability comparison, not a source, asset, interface, or directory-layout migration. NoxShark does not reuse Wireshark code, visual identity, or protocol dissectors.

## Current workflow coverage

| Analyst workflow | NoxShark today | Deliberate boundary / next step |
| --- | --- | --- |
| Open a saved capture | Explicit local file selection for classic PCAP and a bounded PCAPNG subset, including capture-provided endpoint labels | More PCAPNG blocks, link types, and interoperability fixtures |
| Find a packet | Sortable packet list with source, destination, protocol, length, relative time, mark state, direct frame navigation, and `Ctrl+G` | Column customization and byte-range selection |
| Narrow the result | Display-filter parser, quick protocol filters, local saved presets, inline syntax feedback, and `Ctrl+F` | Field completion, richer diagnostics, ranges, and filter macros |
| Inspect decoded data | Typed protocol tree, packet details, bounded hex view, DNS/DHCP/HTTP/TLS metadata | More dissectors and protocol-field coverage |
| Investigate a flow | Endpoint and port-aware conversation summaries, stream reconstruction, follow-stream view, and observed handshake timing | Application response timing and richer flow graphs/tables |
| Triage suspicious packets | Expert diagnostics for DNS errors, unusual TCP flags, undecoded payload, and reassembly gaps | More evidence categories and per-protocol expert rules |
| Export evidence | CSV, filtered classic-PCAP, selected-frame bytes, CLI table/CSV/JSON/summary | Structured report templates and batch workflows |
| Capture live traffic | Intentionally disabled desktop control and an isolated Windows Npcap boundary | Reviewed interface picker, explicit user authorization, and adapter integration |

## Accessibility and local-first decisions

- `Ctrl+O` opens a capture; `Ctrl+F` moves focus to the display filter; `Ctrl+G` moves focus to frame navigation.
- Invalid filters are called out in the toolbar instead of being represented only as an empty result set.
- Saved filters are written only after an explicit save action to the user's local configuration directory. They are neither uploaded nor shared automatically.
- Capture data is selected explicitly and parsed locally. NoxShark does not expose shell execution through the desktop interface.

## Why the structures differ

Wireshark has a mature multi-language codebase with many platform integrations and a much broader protocol catalog. NoxShark uses a Rust workspace split into an offline core, desktop app, CLI, and privileged-capture boundary. That keeps untrusted file parsing separate from native capture privileges and makes each parity milestone testable without claiming full compatibility early.

For the detailed implementation boundary, see [PARITY_PLAN.md](PARITY_PLAN.md), [FEATURES.md](../FEATURES.md), and [ORGANIZATION.md](ORGANIZATION.md).

# Testing and parser safety

NoxShark treats all capture files as untrusted input. The core test suite covers valid decode paths, malformed-input rejection, filter grammar, stream reassembly, analysis summaries, and PCAP/PCAPNG compatibility cases.

## Local checks

```powershell
cargo fmt --all -- --check
cargo test --workspace --exclude noxshark-capture-npcap
cargo check --workspace
```

The Npcap crate is excluded from the ordinary test command when the Npcap SDK is not installed, because Windows linking requires `wpcap.lib`. The core parser and desktop remain fully testable without that SDK.

## Capture fixtures

Only scrubbed, redistributable fixture captures belong in `tests/fixtures/`. Local captures are ignored by default. A new parser feature should include at least one success case and one malformed or truncated-input case where practical.

## Fuzzing boundary

Future fuzz targets should exercise `read_pcap`, `read_pcapng`, protocol decoders, and display-filter tokenization. Fuzzing must run offline with bounded inputs and must not invoke Npcap, interfaces, shell commands, or live sockets.

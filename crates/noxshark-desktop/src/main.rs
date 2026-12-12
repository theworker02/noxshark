use eframe::egui::{self, Align, Color32, Frame, Layout, RichText, Stroke};
use noxshark_core::{
    CaptureAvailability, CaptureStatistics, DisplayFilter, Packet, PacketField, PacketFieldValue,
    bidirectional_conversations, conversations, endpoints, expert_info, npcap_availability,
    packet_fields, read_pcap, reassemble_tcp_streams, tcp_handshake_timings, write_pcap,
};
use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Workspace {
    #[default]
    Packets,
    Endpoints,
    Conversations,
    Timing,
    Expert,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum InspectorTab {
    #[default]
    Details,
    Hex,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ConversationMode {
    Directional,
    #[default]
    Bidirectional,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum PacketSort {
    #[default]
    Number,
    Time,
    Source,
    Destination,
    Protocol,
    Length,
}

impl PacketSort {
    const fn label(self) -> &'static str {
        match self {
            Self::Number => "No.",
            Self::Time => "Time",
            Self::Source => "Source",
            Self::Destination => "Destination",
            Self::Protocol => "Protocol",
            Self::Length => "Length",
        }
    }
}

#[derive(Debug, Clone)]
struct SavedFilter {
    name: String,
    expression: String,
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 780.0])
            .with_min_inner_size([900.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native(
        "NoxShark",
        options,
        Box::new(|cc| {
            configure_style(&cc.egui_ctx);
            Ok(Box::<NoxSharkApp>::default())
        }),
    )
}

fn configure_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::dark();
    style.visuals.panel_fill = Color32::from_rgb(15, 18, 25);
    style.visuals.window_fill = Color32::from_rgb(20, 24, 33);
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    ctx.set_style(style);
}

fn protocol_color(packet: &Packet) -> Color32 {
    if packet.tls.is_some() {
        Color32::from_rgb(186, 142, 255)
    } else if packet.dns.is_some() {
        Color32::from_rgb(112, 210, 170)
    } else if packet.http.is_some() {
        Color32::from_rgb(113, 184, 255)
    } else if packet.dhcp.is_some() {
        Color32::from_rgb(244, 185, 103)
    } else {
        Color32::from_rgb(192, 205, 224)
    }
}

fn packet_endpoint_label(address: &str, name: Option<&str>) -> String {
    name.map_or_else(|| address.to_owned(), |name| format!("{name} ({address})"))
}

fn field_value(value: &PacketFieldValue) -> String {
    match value {
        PacketFieldValue::Text(value) => value.clone(),
        PacketFieldValue::Unsigned(value) => value.to_string(),
        PacketFieldValue::Boolean(value) => value.to_string(),
    }
}

fn field_group(ui: &mut egui::Ui, label: &str, fields: &[PacketField], prefix: &str) {
    let relevant: Vec<_> = fields
        .iter()
        .filter(|field| field.name.starts_with(prefix))
        .collect();
    if relevant.is_empty() {
        return;
    }
    ui.collapsing(RichText::new(label).strong(), |ui| {
        egui::Grid::new(format!("{prefix}-fields"))
            .num_columns(2)
            .show(ui, |ui| {
                for field in relevant {
                    ui.monospace(field.name);
                    ui.label(field_value(&field.value));
                    ui.end_row();
                }
            });
    });
}

fn endpoint_label(address: &str, port: Option<u16>) -> String {
    port.map_or_else(|| address.to_owned(), |port| format!("{address}:{port}"))
}

fn saved_filter_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA")
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME"))
        .or_else(|| std::env::var_os("HOME"))?;
    Some(
        PathBuf::from(base)
            .join("NoxShark")
            .join("saved-filters.tsv"),
    )
}

fn load_saved_filters() -> Vec<SavedFilter> {
    let Some(path) = saved_filter_path() else {
        return Vec::new();
    };
    let Ok(contents) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    contents
        .lines()
        .filter_map(|line| {
            let (name, expression) = line.split_once('\t')?;
            (!name.trim().is_empty() && !expression.trim().is_empty()).then(|| SavedFilter {
                name: name.to_owned(),
                expression: expression.to_owned(),
            })
        })
        .collect()
}

struct NoxSharkApp {
    packets: Vec<Packet>,
    filter_text: String,
    go_to_frame: String,
    status: String,
    selected: Option<usize>,
    file: Option<PathBuf>,
    workspace: Workspace,
    marked_packets: BTreeSet<usize>,
    inspector_tab: InspectorTab,
    show_stream: bool,
    conversation_mode: ConversationMode,
    packet_sort: PacketSort,
    packet_sort_descending: bool,
    saved_filters: Vec<SavedFilter>,
    saved_filter_name: String,
}

impl Default for NoxSharkApp {
    fn default() -> Self {
        Self {
            packets: Vec::new(),
            filter_text: String::new(),
            go_to_frame: String::new(),
            status: String::new(),
            selected: None,
            file: None,
            workspace: Workspace::default(),
            marked_packets: BTreeSet::new(),
            inspector_tab: InspectorTab::default(),
            show_stream: false,
            conversation_mode: ConversationMode::default(),
            packet_sort: PacketSort::default(),
            packet_sort_descending: false,
            saved_filters: load_saved_filters(),
            saved_filter_name: String::new(),
        }
    }
}

impl NoxSharkApp {
    fn persist_saved_filters(&self) -> Result<(), String> {
        let Some(path) = saved_filter_path() else {
            return Err("no local configuration directory is available".into());
        };
        let directory = path
            .parent()
            .ok_or_else(|| "saved-filter path has no parent directory".to_owned())?;
        std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
        let data = self
            .saved_filters
            .iter()
            .map(|filter| format!("{}\t{}", filter.name, filter.expression))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(path, data).map_err(|error| error.to_string())
    }

    fn save_current_filter(&mut self) {
        let expression = self.filter_text.trim();
        if expression.is_empty() {
            self.status = "Enter a display filter before saving it".into();
            return;
        }
        if let Err(error) = DisplayFilter::parse(expression) {
            self.status = format!("Cannot save an invalid display filter: {error}");
            return;
        }
        let mut name = self.saved_filter_name.trim().to_owned();
        if name.is_empty() {
            name = format!("Filter {}", self.saved_filters.len() + 1);
        }
        if name.contains(['\t', '\n', '\r']) {
            self.status = "Saved-filter names cannot contain tabs or new lines".into();
            return;
        }
        self.saved_filters.retain(|filter| filter.name != name);
        self.saved_filters.push(SavedFilter {
            name: name.clone(),
            expression: expression.to_owned(),
        });
        match self.persist_saved_filters() {
            Ok(()) => {
                self.status = format!("Saved display filter '{name}' locally");
                self.saved_filter_name.clear();
            }
            Err(error) => self.status = format!("Could not save display filter: {error}"),
        }
    }

    fn remove_saved_filter(&mut self, index: usize) {
        if index >= self.saved_filters.len() {
            return;
        }
        let name = self.saved_filters.remove(index).name;
        match self.persist_saved_filters() {
            Ok(()) => self.status = format!("Removed saved filter '{name}'"),
            Err(error) => self.status = format!("Could not update saved filters: {error}"),
        }
    }

    fn open_capture(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Capture files", &["pcap", "cap", "pcapng"])
            .pick_file()
        else {
            return;
        };
        match std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| read_pcap(&bytes).map_err(|e| e.to_string()))
        {
            Ok(packets) => {
                self.status = format!("Loaded {} packets", packets.len());
                self.file = Some(path);
                self.selected = None;
                self.packets = packets;
            }
            Err(error) => self.status = format!("Could not open capture: {error}"),
        }
    }
    fn filtered(&self) -> Result<Vec<usize>, String> {
        let filter = DisplayFilter::parse(&self.filter_text).map_err(|e| e.to_string())?;
        Ok(self
            .packets
            .iter()
            .enumerate()
            .filter_map(|(index, packet)| {
                filter
                    .as_ref()
                    .is_none_or(|value| value.matches(packet))
                    .then_some(index)
            })
            .collect())
    }

    fn set_quick_filter(&mut self, filter: &str) {
        self.filter_text = filter.into();
        self.selected = None;
        self.workspace = Workspace::Packets;
    }

    fn select_frame(&mut self) {
        let frame_number = match self.go_to_frame.trim().parse::<usize>() {
            Ok(number) if number > 0 => number,
            _ => {
                self.status = "Enter a positive frame number".into();
                return;
            }
        };
        if self
            .packets
            .iter()
            .any(|packet| packet.number == frame_number)
        {
            self.selected = Some(frame_number);
            self.workspace = Workspace::Packets;
            self.status = if self.filtered().is_ok_and(|rows| {
                rows.into_iter()
                    .any(|index| self.packets[index].number == frame_number)
            }) {
                format!("Selected frame {frame_number}")
            } else {
                format!("Selected frame {frame_number}; the current display filter hides it")
            };
        } else {
            self.status = format!("Frame {frame_number} is not present in this capture");
        }
    }

    fn set_packet_sort(&mut self, column: PacketSort) {
        if self.packet_sort == column {
            self.packet_sort_descending = !self.packet_sort_descending;
        } else {
            self.packet_sort = column;
            self.packet_sort_descending = false;
        }
    }

    fn sort_packet_rows(&self, rows: &mut [usize]) {
        rows.sort_by(|left_index, right_index| {
            let left = &self.packets[*left_index];
            let right = &self.packets[*right_index];
            let ordering = match self.packet_sort {
                PacketSort::Number => left.number.cmp(&right.number),
                PacketSort::Time => left.timestamp_micros.cmp(&right.timestamp_micros),
                PacketSort::Source => left.summary.source.cmp(&right.summary.source),
                PacketSort::Destination => left.summary.destination.cmp(&right.summary.destination),
                PacketSort::Protocol => left
                    .summary
                    .protocol
                    .label()
                    .cmp(right.summary.protocol.label()),
                PacketSort::Length => left.captured_len.cmp(&right.captured_len),
            };
            if self.packet_sort_descending {
                ordering.reverse()
            } else {
                ordering
            }
        });
    }

    fn packet_time(&self, packet: &Packet) -> String {
        let origin = self
            .packets
            .first()
            .map_or(packet.timestamp_micros, |first| first.timestamp_micros);
        let elapsed = packet.timestamp_micros.saturating_sub(origin);
        format!("{:.6}", elapsed as f64 / 1_000_000.0)
    }

    fn filtered_packets(&self) -> Result<Vec<Packet>, String> {
        self.filtered().map(|rows| {
            rows.into_iter()
                .map(|index| self.packets[index].clone())
                .collect()
        })
    }

    fn export_filtered_csv(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("noxshark-packets.csv")
            .add_filter("CSV", &["csv"])
            .save_file()
        else {
            return;
        };
        let packets = match self.filtered_packets() {
            Ok(packets) => packets,
            Err(error) => {
                self.status = format!("Could not export packets: {error}");
                return;
            }
        };
        let escape = |value: &str| format!("\"{}\"", value.replace('\"', "\"\""));
        let mut output = "number,time_seconds,source,destination,protocol,length,info\n".to_owned();
        for packet in &packets {
            output.push_str(&format!(
                "{},{},{},{},{},{},{}\n",
                packet.number,
                self.packet_time(packet),
                escape(&packet.summary.source),
                escape(&packet.summary.destination),
                packet.summary.protocol.label(),
                packet.captured_len,
                escape(&packet.summary.info),
            ));
        }
        match std::fs::write(&path, output) {
            Ok(()) => {
                self.status = format!("Exported {} packets to {}", packets.len(), path.display())
            }
            Err(error) => self.status = format!("Could not write export: {error}"),
        }
    }

    fn export_filtered_pcap(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("noxshark-filtered.pcap")
            .add_filter("PCAP", &["pcap"])
            .save_file()
        else {
            return;
        };
        let packets = match self.filtered_packets() {
            Ok(packets) => packets,
            Err(error) => {
                self.status = format!("Could not export packets: {error}");
                return;
            }
        };
        match std::fs::write(&path, write_pcap(&packets)) {
            Ok(()) => {
                self.status = format!(
                    "Exported {} filtered packets as {}",
                    packets.len(),
                    path.display()
                )
            }
            Err(error) => self.status = format!("Could not write PCAP export: {error}"),
        }
    }

    fn export_selected_bytes(&mut self) {
        let Some(number) = self.selected else {
            self.status = "Select a frame before exporting its bytes".into();
            return;
        };
        let Some(packet) = self.packets.iter().find(|packet| packet.number == number) else {
            self.status = "Selected frame is no longer available".into();
            return;
        };
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(format!("noxshark-frame-{number}.bin"))
            .add_filter("Binary data", &["bin"])
            .save_file()
        else {
            return;
        };
        match std::fs::write(&path, &packet.bytes) {
            Ok(()) => {
                self.status = format!(
                    "Exported {} bytes from frame {}",
                    packet.bytes.len(),
                    number
                )
            }
            Err(error) => self.status = format!("Could not write frame bytes: {error}"),
        }
    }

    fn show_endpoints(&self, ui: &mut egui::Ui) {
        let packets = match self.filtered_packets() {
            Ok(packets) => packets,
            Err(error) => {
                ui.colored_label(Color32::LIGHT_RED, error);
                return;
            }
        };
        let mut rows = endpoints(&packets);
        rows.sort_by(|left, right| right.bytes.cmp(&left.bytes));
        let largest = rows.first().map_or(1, |entry| entry.bytes.max(1));

        ui.horizontal(|ui| {
            ui.label(RichText::new("Endpoints").strong().size(18.0));
            ui.weak(format!(
                "{} addresses in the current display-filter result",
                rows.len()
            ));
        });
        ui.separator();
        if rows.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.weak("No endpoints match the current display filter.");
            });
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("endpoints")
            .show(ui, |ui| {
                for endpoint in rows {
                    Frame::group(ui.style())
                        .fill(Color32::from_rgb(20, 24, 33))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(42, 50, 67)))
                        .inner_margin(egui::Margin::symmetric(12, 9))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&endpoint.address).strong());
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.monospace(format!("{} B", endpoint.bytes));
                                    ui.weak(format!("{} packets", endpoint.packets));
                                });
                            });
                            ui.add(
                                egui::ProgressBar::new(endpoint.bytes as f32 / largest as f32)
                                    .fill(Color32::from_rgb(100, 147, 235))
                                    .show_percentage(),
                            );
                        });
                    ui.add_space(5.0);
                }
            });
    }

    fn show_conversations(&mut self, ui: &mut egui::Ui) {
        let packets = match self.filtered_packets() {
            Ok(packets) => packets,
            Err(error) => {
                ui.colored_label(Color32::LIGHT_RED, error);
                return;
            }
        };
        let mut directional = conversations(&packets);
        directional.sort_by(|left, right| right.bytes.cmp(&left.bytes));
        let mut bidirectional = bidirectional_conversations(&packets);
        bidirectional.sort_by(|left, right| right.bytes.cmp(&left.bytes));
        ui.horizontal(|ui| {
            ui.label(RichText::new("Conversations").strong().size(18.0));
            ui.selectable_value(
                &mut self.conversation_mode,
                ConversationMode::Bidirectional,
                format!("Bidirectional ({})", bidirectional.len()),
            );
            ui.selectable_value(
                &mut self.conversation_mode,
                ConversationMode::Directional,
                format!("Directional ({})", directional.len()),
            );
        });
        ui.separator();
        if directional.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.weak("No conversations match the current display filter.");
            });
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("conversations")
            .show(ui, |ui| {
                egui::Grid::new("conversation-grid")
                    .striped(true)
                    .min_col_width(88.0)
                    .show(ui, |ui| {
                        ui.strong("Endpoint A / Source");
                        ui.strong("Endpoint B / Destination");
                        ui.strong("Protocol");
                        ui.strong("Packets");
                        ui.strong("Bytes");
                        if self.conversation_mode == ConversationMode::Bidirectional {
                            ui.strong("Directions");
                        }
                        ui.end_row();
                        match self.conversation_mode {
                            ConversationMode::Directional => {
                                for conversation in directional {
                                    ui.label(endpoint_label(
                                        &conversation.source,
                                        conversation.source_port,
                                    ));
                                    ui.label(endpoint_label(
                                        &conversation.destination,
                                        conversation.destination_port,
                                    ));
                                    ui.label(conversation.protocol);
                                    ui.label(conversation.packets.to_string());
                                    ui.monospace(format!("{} B", conversation.bytes));
                                    ui.end_row();
                                }
                            }
                            ConversationMode::Bidirectional => {
                                for conversation in bidirectional {
                                    ui.label(endpoint_label(
                                        &conversation.endpoint_a,
                                        conversation.endpoint_a_port,
                                    ));
                                    ui.label(endpoint_label(
                                        &conversation.endpoint_b,
                                        conversation.endpoint_b_port,
                                    ));
                                    ui.label(conversation.protocol);
                                    ui.label(conversation.packets.to_string());
                                    ui.monospace(format!("{} B", conversation.bytes));
                                    ui.label(conversation.observed_directions.to_string());
                                    ui.end_row();
                                }
                            }
                        }
                    });
            });
    }

    fn show_timing(&self, ui: &mut egui::Ui) {
        let packets = match self.filtered_packets() {
            Ok(packets) => packets,
            Err(error) => {
                ui.colored_label(Color32::LIGHT_RED, error);
                return;
            }
        };
        let timings = tcp_handshake_timings(&packets);
        ui.horizontal(|ui| {
            ui.label(RichText::new("TCP handshake timing").strong().size(18.0));
            ui.weak(format!(
                "{} completed SYN → SYN/ACK observations",
                timings.len()
            ));
        });
        ui.small("Elapsed time is measured between observed TCP SYN and reverse SYN/ACK frames; it is not application response time.");
        ui.separator();
        if timings.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.weak("No complete TCP handshakes match the current display filter.");
            });
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("timing")
            .show(ui, |ui| {
                egui::Grid::new("timing-grid")
                    .striped(true)
                    .min_col_width(90.0)
                    .show(ui, |ui| {
                        ui.strong("Client");
                        ui.strong("Server");
                        ui.strong("SYN");
                        ui.strong("SYN/ACK");
                        ui.strong("Elapsed");
                        ui.end_row();
                        for timing in timings {
                            ui.label(endpoint_label(&timing.client, Some(timing.client_port)));
                            ui.label(endpoint_label(&timing.server, Some(timing.server_port)));
                            ui.label(timing.syn_packet.to_string());
                            ui.label(timing.syn_ack_packet.to_string());
                            ui.monospace(format!("{:.3} ms", timing.rtt_micros as f64 / 1_000.0));
                            ui.end_row();
                        }
                    });
            });
    }

    fn show_expert_info(&self, ui: &mut egui::Ui) {
        let packets = match self.filtered_packets() {
            Ok(packets) => packets,
            Err(error) => {
                ui.colored_label(Color32::LIGHT_RED, error);
                return;
            }
        };
        let diagnostics = expert_info(&packets);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Expert information").strong().size(18.0));
            ui.weak(format!(
                "{} diagnostics in the current display-filter result",
                diagnostics.len()
            ));
        });
        ui.separator();
        if diagnostics.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label(RichText::new("No current expert diagnostics.").strong());
                ui.weak("This is not a guarantee that the capture is benign.");
            });
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("expert-info")
            .show(ui, |ui| {
                for diagnostic in diagnostics {
                    let color = match diagnostic.severity {
                        noxshark_core::ExpertSeverity::Warning => Color32::from_rgb(244, 185, 103),
                        noxshark_core::ExpertSeverity::Note => Color32::from_rgb(137, 178, 255),
                    };
                    Frame::group(ui.style())
                        .fill(Color32::from_rgb(20, 24, 33))
                        .stroke(Stroke::new(1.0, Color32::from_rgb(42, 50, 67)))
                        .inner_margin(egui::Margin::symmetric(12, 9))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(diagnostic.severity.label())
                                        .color(color)
                                        .strong(),
                                );
                                ui.weak(diagnostic.category);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.monospace(format!("Frame {}", diagnostic.packet_number));
                                });
                            });
                            ui.label(RichText::new(diagnostic.summary).strong());
                            ui.small(diagnostic.details);
                        });
                    ui.add_space(5.0);
                }
            });
    }
}

impl eframe::App for NoxSharkApp {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let open_shortcut =
            ctx.input(|input| input.modifiers.ctrl && input.key_pressed(egui::Key::O));
        let filter_shortcut =
            ctx.input(|input| input.modifiers.ctrl && input.key_pressed(egui::Key::F));
        let go_to_shortcut =
            ctx.input(|input| input.modifiers.ctrl && input.key_pressed(egui::Key::G));
        if open_shortcut {
            self.open_capture();
        }
        if filter_shortcut {
            ctx.memory_mut(|memory| memory.request_focus(egui::Id::new("display-filter")));
        }
        if go_to_shortcut {
            ctx.memory_mut(|memory| memory.request_focus(egui::Id::new("go-to-frame")));
        }
        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(
                    RichText::new("NOXSHARK")
                        .strong()
                        .color(Color32::from_rgb(137, 178, 255)),
                );
                ui.separator();
                if ui.button("Open capture").on_hover_text("Ctrl+O").clicked() {
                    self.open_capture();
                }
                if ui.button("Export CSV").clicked() {
                    self.export_filtered_csv();
                }
                if ui.button("Save filtered PCAP").clicked() {
                    self.export_filtered_pcap();
                }
                let availability = npcap_availability();
                ui.add_enabled(false, egui::Button::new("Start capture"));
                if let CaptureAvailability::Unavailable(reason) = availability {
                    ui.small(reason);
                }
                ui.label(RichText::new("Offline analysis · Live capture adapter pending").weak());
            });
            ui.horizontal(|ui| {
                ui.label("Display filter");
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.filter_text)
                        .id(egui::Id::new("display-filter"))
                        .hint_text("(tls or http) and frame.length >= 256"),
                );
                if response.changed() {
                    self.selected = None;
                }
                if ui.small_button("Clear").clicked() {
                    self.set_quick_filter("");
                }
                ui.separator();
                ui.weak("Quick filters");
                if ui.small_button("TLS").clicked() {
                    self.set_quick_filter("protocol == TLS");
                }
                if ui.small_button("DNS").clicked() {
                    self.set_quick_filter("protocol == DNS");
                }
                if ui.small_button("HTTP").clicked() {
                    self.set_quick_filter("protocol == HTTP");
                }
                if ui.small_button("TCP").clicked() {
                    self.set_quick_filter("protocol == TCP");
                }
                ui.separator();
                ui.label("Go to frame");
                let go_response = ui.add(
                    egui::TextEdit::singleline(&mut self.go_to_frame)
                        .id(egui::Id::new("go-to-frame"))
                        .desired_width(58.0)
                        .hint_text("No."),
                );
                if ui.small_button("Go").clicked()
                    || (go_response.lost_focus()
                        && ui.input(|input| input.key_pressed(egui::Key::Enter)))
                {
                    self.select_frame();
                }
            });
            if !self.filter_text.trim().is_empty() {
                if let Err(error) = DisplayFilter::parse(&self.filter_text) {
                    ui.colored_label(Color32::LIGHT_RED, format!("Display filter error: {error}"));
                }
            }
            let saved_filters = self.saved_filters.clone();
            let mut apply_saved = None;
            let mut remove_saved = None;
            ui.horizontal(|ui| {
                ui.label("Saved filter");
                ui.add(
                    egui::TextEdit::singleline(&mut self.saved_filter_name)
                        .hint_text("Name current filter"),
                );
                if ui.small_button("Save").clicked() {
                    self.save_current_filter();
                }
                for (index, saved) in saved_filters.iter().enumerate() {
                    if ui.small_button(&saved.name).clicked() {
                        apply_saved = Some(saved.expression.clone());
                    }
                    if ui
                        .small_button("×")
                        .on_hover_text(format!("Remove {}", saved.name))
                        .clicked()
                    {
                        remove_saved = Some(index);
                    }
                }
            });
            if let Some(expression) = apply_saved {
                self.set_quick_filter(&expression);
                self.status = "Applied saved display filter".into();
            }
            if let Some(index) = remove_saved {
                self.remove_saved_filter(index);
            }
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.workspace, Workspace::Packets, "Packets");
                ui.selectable_value(&mut self.workspace, Workspace::Endpoints, "Endpoints");
                ui.selectable_value(
                    &mut self.workspace,
                    Workspace::Conversations,
                    "Conversations",
                );
                ui.selectable_value(&mut self.workspace, Workspace::Timing, "TCP timing");
                ui.selectable_value(&mut self.workspace, Workspace::Expert, "Expert info");
                if !self.filter_text.is_empty() {
                    ui.separator();
                    ui.label(
                        RichText::new(format!("Filtered: {}", self.filter_text))
                            .color(Color32::from_rgb(137, 178, 255)),
                    );
                }
            });
        });
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(if self.status.is_empty() {
                    "Ready — open an Ethernet PCAP file to begin."
                } else {
                    &self.status
                });
                ui.separator();
                ui.label(format!("{} packets", self.packets.len()));
                if let Some(path) = &self.file {
                    ui.separator();
                    ui.label(path.display().to_string());
                }
            });
        });
        egui::SidePanel::left("sessions")
            .resizable(true)
            .default_width(210.0)
            .show(ctx, |ui| {
                ui.heading("Analysis");
                ui.separator();
                let stats = CaptureStatistics::from_packets(&self.packets);
                ui.label(RichText::new("Capture overview").strong());
                ui.label(format!("{} frames · {} bytes", stats.total_packets, stats.total_bytes));
                ui.small(format!("IPv4 {} · IPv6 {}", stats.ipv4_packets, stats.ipv6_packets));
                ui.small(format!(
                    "TLS {} · DNS {} · DHCP {}",
                    stats.tls_packets, stats.dns_packets, stats.dhcp_packets
                ));
                ui.small(format!("HTTP {} · ARP {}", stats.http_packets, stats.arp_packets));
                ui.small(format!("TCP {} · UDP {} · VLAN {}", stats.tcp_packets, stats.udp_packets, stats.vlan_packets));
                ui.separator();
                ui.label(RichText::new("Top endpoints").strong());
                let mut endpoint_rows = endpoints(&self.packets);
                endpoint_rows.sort_by(|left, right| right.bytes.cmp(&left.bytes));
                for endpoint in endpoint_rows.iter().take(5) {
                    ui.small(format!("{} · {} packets · {} B", endpoint.address, endpoint.packets, endpoint.bytes));
                }
                ui.label(RichText::new("Conversations").strong());
                ui.small(format!("{} directional flows", conversations(&self.packets).len()));
                ui.separator();
                ui.label(RichText::new("Capture filters").strong());
                ui.small("Validated syntax ready for an approved live adapter:");
                ui.monospace("tcp and port 443");
                ui.monospace("host 10.0.0.1");
                ui.separator();
                ui.label(RichText::new("TLS visibility").strong());
                ui.small("NoxShark surfaces record and ClientHello SNI metadata. It does not decrypt traffic or bypass encryption.");
            });
        egui::CentralPanel::default().show(ctx, |ui| match self.filtered() {
            Err(error) if self.workspace == Workspace::Packets => {
                ui.colored_label(Color32::LIGHT_RED, error);
            }
            _ if self.workspace == Workspace::Endpoints => self.show_endpoints(ui),
            _ if self.workspace == Workspace::Conversations => self.show_conversations(ui),
            _ if self.workspace == Workspace::Timing => self.show_timing(ui),
            _ if self.workspace == Workspace::Expert => self.show_expert_info(ui),
            Ok(mut rows) => {
                if self.packets.is_empty() {
                    ui.with_layout(Layout::top_down(Align::Center), |ui| {
                        ui.add_space((ui.available_height() * 0.19).max(32.0));
                        Frame::group(ui.style())
                            .fill(Color32::from_rgb(20, 24, 33))
                            .stroke(Stroke::new(1.0, Color32::from_rgb(49, 59, 78)))
                            .corner_radius(10.0)
                            .inner_margin(egui::Margin::symmetric(32, 28))
                            .show(ui, |ui| {
                                ui.set_width(520.0);
                                ui.vertical_centered(|ui| {
                                    ui.label(
                                        RichText::new("Inspect a capture, locally")
                                            .size(25.0)
                                            .strong()
                                            .color(Color32::from_rgb(188, 211, 255)),
                                    );
                                    ui.add_space(8.0);
                                    ui.label(
                                        "Open an Ethernet PCAP or PCAPNG file to explore decoded packets,\nprotocol metadata, endpoints, conversations, and TCP stream health.",
                                    );
                                    ui.add_space(18.0);
                                    if ui.button("Open capture file").clicked() {
                                        self.open_capture();
                                    }
                                    ui.add_space(10.0);
                                    ui.small(
                                        "Files are analyzed on this device. NoxShark does not upload capture data. Press Ctrl+O to open a capture.",
                                    );
                                });
                            });
                    });
                    return;
                }
                self.sort_packet_rows(&mut rows);
                let mut requested_selection = None;
                let mut requested_sort = None;
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Packets ({})", rows.len())).strong());
                    ui.label("Click a row to inspect its decoded layers.");
                });
                ui.separator();
                if rows.is_empty() {
                    ui.add_space(36.0);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("No packets match this display filter.").strong());
                        ui.small("Try a broader filter or clear the display-filter field above.");
                    });
                    return;
                }
                egui::ScrollArea::vertical()
                    .id_salt("packet-list")
                    .show(ui, |ui| {
                        egui::Grid::new("packets")
                            .striped(true)
                            .min_col_width(68.0)
                            .show(ui, |ui| {
                                for column in [
                                    PacketSort::Number,
                                    PacketSort::Time,
                                    PacketSort::Source,
                                    PacketSort::Destination,
                                    PacketSort::Protocol,
                                    PacketSort::Length,
                                ] {
                                    let indicator = if self.packet_sort == column {
                                        if self.packet_sort_descending { " ↓" } else { " ↑" }
                                    } else {
                                        ""
                                    };
                                    if ui
                                        .selectable_label(
                                            false,
                                            format!("{}{}", column.label(), indicator),
                                        )
                                        .on_hover_text("Sort packet list")
                                        .clicked()
                                    {
                                        requested_sort = Some(column);
                                    }
                                }
                                ui.strong("Mark");
                                ui.strong("Info");
                                ui.end_row();
                                for index in rows {
                                    let packet = &self.packets[index];
                                    let selected = self.selected == Some(packet.number);
                                    if ui
                                        .selectable_label(selected, packet.number.to_string())
                                        .clicked()
                                    {
                                        requested_selection = Some(packet.number);
                                    }
                                    ui.monospace(self.packet_time(packet));
                                    ui.label(packet_endpoint_label(
                                        &packet.summary.source,
                                        packet.summary.source_name.as_deref(),
                                    ));
                                    ui.label(packet_endpoint_label(
                                        &packet.summary.destination,
                                        packet.summary.destination_name.as_deref(),
                                    ));
                                    ui.label(
                                        RichText::new(packet.summary.protocol.label())
                                            .color(protocol_color(packet))
                                            .strong(),
                                    );
                                    ui.label(packet.captured_len.to_string());
                                    let marked = self.marked_packets.contains(&packet.number);
                                    if ui.selectable_label(marked, if marked { "★" } else { "☆" }).clicked() {
                                        if marked {
                                            self.marked_packets.remove(&packet.number);
                                        } else {
                                            self.marked_packets.insert(packet.number);
                                        }
                                    }
                                    ui.label(&packet.summary.info);
                                    ui.end_row();
                                }
                            });
                    });
                if let Some(number) = requested_selection {
                    self.selected = Some(number);
                }
                if let Some(column) = requested_sort {
                    self.set_packet_sort(column);
                }
            }
            Err(_) => {}
        });
        let mut export_selected_bytes = false;
        egui::TopBottomPanel::bottom("detail")
            .resizable(true)
            .default_height(170.0)
            .show(ctx, |ui| {
                ui.heading("Packet inspector");
                if let Some(number) = self.selected {
                    if let Some(packet) = self.packets.iter().find(|packet| packet.number == number)
                    {
                        ui.monospace(format!(
                            "Frame {} · {} bytes · layers: {}",
                            packet.number,
                            packet.captured_len,
                            packet
                                .protocols
                                .iter()
                                .map(|p| p.label())
                                .collect::<Vec<_>>()
                                .join(" → ")
                        ));
                        ui.horizontal(|ui| {
                            ui.selectable_value(
                                &mut self.inspector_tab,
                                InspectorTab::Details,
                                "Details",
                            );
                            ui.selectable_value(
                                &mut self.inspector_tab,
                                InspectorTab::Hex,
                                "Hex preview",
                            );
                            let marked = self.marked_packets.contains(&packet.number);
                            if ui
                                .small_button(if marked { "Unmark frame" } else { "Mark frame" })
                                .clicked()
                            {
                                if marked {
                                    self.marked_packets.remove(&packet.number);
                                } else {
                                    self.marked_packets.insert(packet.number);
                                }
                            }
                            if ui.small_button("Export frame bytes").clicked() {
                                export_selected_bytes = true;
                            }
                        });
                        ui.separator();
                        if self.inspector_tab == InspectorTab::Details {
                            let fields = packet_fields(packet);
                            ui.collapsing(RichText::new("Protocol tree").strong(), |ui| {
                                field_group(ui, "Frame", &fields, "frame.");
                                field_group(ui, "Network", &fields, "ip.");
                                field_group(ui, "Transport", &fields, "tcp.");
                                field_group(ui, "DNS", &fields, "dns.");
                                ui.collapsing(RichText::new("Decoded layers").strong(), |ui| {
                                    for protocol in &packet.protocols {
                                        ui.monospace(protocol.label());
                                    }
                                });
                            });
                            if let Some(comment) = &packet.capture_comment {
                                ui.label(format!("Capture comment: {comment}"));
                            }
                            if let Some(tls) = &packet.tls {
                                ui.label(format!(
                                    "TLS: {} · {}{}",
                                    tls.record_type,
                                    tls.version,
                                    tls.server_name
                                        .as_ref()
                                        .map(|s| format!(" · SNI {s}"))
                                        .unwrap_or_default()
                                ));
                            }
                            if let Some(dns) = &packet.dns {
                                ui.label(format!(
                                    "DNS: {} · transaction {:04x}{}",
                                    if dns.is_response { "response" } else { "query" },
                                    dns.transaction_id,
                                    dns.query_type
                                        .as_ref()
                                        .map(|query_type| format!(" · {query_type}"))
                                        .unwrap_or_default(),
                                ));
                                if dns.is_response {
                                    ui.label(format!(
                                        "DNS response: {} · {} answer(s)",
                                        dns.response_code, dns.answer_count
                                    ));
                                for answer in &dns.answer_summaries {
                                    ui.monospace(format!("↳ {answer}"));
                                }
                                if usize::from(dns.answer_count) > dns.answer_summaries.len() {
                                    ui.weak("Additional DNS answers are not shown in this bounded preview.");
                                }
                                }
                            }
                            if let Some(dhcp) = &packet.dhcp {
                                ui.label(format!(
                                    "DHCP: {}{}{}",
                                    dhcp.message_type.as_deref().unwrap_or("message"),
                                    dhcp.client_hostname
                                        .as_ref()
                                        .map(|name| format!(" · host {name}"))
                                        .unwrap_or_default(),
                                    dhcp.requested_ip
                                        .as_ref()
                                        .map(|ip| format!(" · requested IP {ip}"))
                                        .unwrap_or_default(),
                                ));
                            }
                            if let Some(http) = &packet.http {
                                ui.label(format!(
                                    "HTTP {}: {} {}{}",
                                    http.message_type,
                                    http.method_or_status,
                                    http.target_or_reason,
                                    http.host
                                        .as_ref()
                                        .map(|host| format!(" · Host {host}"))
                                        .unwrap_or_default()
                                ));
                            }
                            if let Some(tcp) = &packet.tcp {
                                ui.label(format!(
                                    "TCP: seq {} · ack {} · window {} · flags {} · payload {} bytes",
                                    tcp.sequence_number,
                                    tcp.acknowledgement_number,
                                    tcp.window_size,
                                    if tcp.flags.is_empty() {
                                        "—".to_owned()
                                    } else {
                                        tcp.flags.join(", ")
                                    },
                                    tcp.payload_len,
                                ));
                                let mut tcp_options = Vec::new();
                                if let Some(mss) = tcp.options.maximum_segment_size {
                                    tcp_options.push(format!("MSS {mss}"));
                                }
                                if let Some(scale) = tcp.options.window_scale {
                                    tcp_options.push(format!("window scale {scale}"));
                                }
                                if tcp.options.sack_permitted {
                                    tcp_options.push("SACK permitted".into());
                                }
                                if let Some((value, echo)) = tcp.options.timestamp {
                                    tcp_options.push(format!("TS {value}/{echo}"));
                                }
                                if tcp.options.unknown_option_count > 0 {
                                    tcp_options.push(format!(
                                        "{} unrecognized option(s)",
                                        tcp.options.unknown_option_count
                                    ));
                                }
                                if !tcp_options.is_empty() {
                                    ui.small(format!("TCP options: {}", tcp_options.join(" · ")));
                                }
                                let streams = reassemble_tcp_streams(&self.packets);
                                if let Some(stream) = streams
                                    .iter()
                                    .find(|stream| stream.packet_numbers.contains(&packet.number))
                                {
                                    ui.label(format!(
                                        "Reassembled stream: {} bytes · {} gap(s)",
                                        stream.bytes.len(),
                                        stream.gap_count
                                    ));
                                    if ui.small_button("Follow TCP stream").clicked() {
                                        self.show_stream = true;
                                    }
                                }
                            }
                        } else {
                            let hex = packet
                                .bytes
                                .iter()
                                .take(128)
                                .map(|b| format!("{b:02x}"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Bounded hex preview").strong());
                                if ui.small_button("Copy hex").clicked() {
                                    ctx.copy_text(hex.clone());
                                    self.status = format!(
                                        "Copied {} preview bytes from frame {}",
                                        packet.bytes.len().min(128),
                                        packet.number
                                    );
                                }
                            });
                            ui.monospace(hex);
                        }
                    }
                } else {
                    ui.weak("Select a packet to view its decoded details and bounded hex preview.");
                }
            });
        if export_selected_bytes {
            self.export_selected_bytes();
        }
        if self.show_stream {
            let stream = self.selected.and_then(|number| {
                reassemble_tcp_streams(&self.packets)
                    .into_iter()
                    .find(|candidate| candidate.packet_numbers.contains(&number))
            });
            if let Some(stream) = stream {
                let stream_hex = stream
                    .bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let text_preview = format!("{:?}", String::from_utf8_lossy(&stream.bytes));
                egui::Window::new("Follow TCP stream")
                    .open(&mut self.show_stream)
                    .default_width(720.0)
                    .default_height(440.0)
                    .show(ctx, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{}:{} → {}:{}",
                                stream.key.source,
                                stream.key.source_port,
                                stream.key.destination,
                                stream.key.destination_port
                            ))
                            .strong(),
                        );
                        ui.weak(format!(
                            "{} payload bytes · {} contributing frame(s) · {} gap(s)",
                            stream.bytes.len(),
                            stream.packet_numbers.len(),
                            stream.gap_count
                        ));
                        ui.horizontal(|ui| {
                            if ui.button("Copy stream hex").clicked() {
                                ctx.copy_text(stream_hex.clone());
                                self.status =
                                    format!("Copied {} stream bytes as hex", stream.bytes.len());
                            }
                            ui.weak(format!("Frames: {:?}", stream.packet_numbers));
                        });
                        ui.separator();
                        ui.label(RichText::new("UTF-8-safe payload preview").strong());
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.monospace(text_preview);
                        });
                    });
            } else {
                self.show_stream = false;
                self.status =
                    "No reassembled TCP payload is available for the selected frame".into();
            }
        }
    }
}

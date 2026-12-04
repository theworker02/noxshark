use crate::model::Packet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayFilter {
    Contains(String),
    Protocol(String),
    Address(String),
    Port(u16),
    Numeric {
        field: NumericField,
        comparison: NumericComparison,
        value: u64,
    },
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
    Not(Box<Self>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumericField {
    FrameNumber,
    FrameLength,
    TcpSequence,
    TcpAcknowledgement,
    DnsAnswers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumericComparison {
    Equal,
    GreaterThan,
    GreaterOrEqual,
    LessThan,
    LessOrEqual,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayFilterError(pub String);
impl std::fmt::Display for DisplayFilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for DisplayFilterError {}

impl DisplayFilter {
    pub fn parse(input: &str) -> Result<Option<Self>, DisplayFilterError> {
        if input.trim().is_empty() {
            return Ok(None);
        }
        let tokens = tokenize(input)?;
        let mut parser = FilterParser {
            tokens,
            position: 0,
        };
        let filter = parser.parse_or()?;
        if parser.peek().is_some() {
            return Err(DisplayFilterError(
                "unexpected token after a complete filter".into(),
            ));
        }
        Ok(Some(filter))
    }
    pub fn matches(&self, packet: &Packet) -> bool {
        match self {
            Self::Protocol(name) => packet
                .protocols
                .iter()
                .any(|protocol| protocol.label().eq_ignore_ascii_case(name)),
            Self::Address(address) => {
                packet.summary.source == *address || packet.summary.destination == *address
            }
            Self::Port(port) => {
                packet.summary.source_port == Some(*port)
                    || packet.summary.destination_port == Some(*port)
            }
            Self::Numeric {
                field,
                comparison,
                value,
            } => numeric_value(packet, *field)
                .is_some_and(|actual| comparison.matches(actual, *value)),
            Self::Contains(term) => format!(
                "{} {} {}",
                packet.summary.source, packet.summary.destination, packet.summary.info
            )
            .to_ascii_lowercase()
            .contains(term),
            Self::And(left, right) => left.matches(packet) && right.matches(packet),
            Self::Or(left, right) => left.matches(packet) || right.matches(packet),
            Self::Not(term) => !term.matches(packet),
        }
    }
}

impl NumericComparison {
    const fn matches(self, actual: u64, expected: u64) -> bool {
        match self {
            Self::Equal => actual == expected,
            Self::GreaterThan => actual > expected,
            Self::GreaterOrEqual => actual >= expected,
            Self::LessThan => actual < expected,
            Self::LessOrEqual => actual <= expected,
        }
    }
}

fn numeric_value(packet: &Packet, field: NumericField) -> Option<u64> {
    match field {
        NumericField::FrameNumber => Some(packet.number as u64),
        NumericField::FrameLength => Some(u64::from(packet.captured_len)),
        NumericField::TcpSequence => packet
            .tcp
            .as_ref()
            .map(|tcp| u64::from(tcp.sequence_number)),
        NumericField::TcpAcknowledgement => packet
            .tcp
            .as_ref()
            .map(|tcp| u64::from(tcp.acknowledgement_number)),
        NumericField::DnsAnswers => packet.dns.as_ref().map(|dns| u64::from(dns.answer_count)),
    }
}

fn tokenize(input: &str) -> Result<Vec<String>, DisplayFilterError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for character in input.chars() {
        match character {
            '(' | ')' => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                tokens.push(character.to_string());
            }
            character if character.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(character),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err(DisplayFilterError("filter is empty".into()));
    }
    Ok(tokens)
}

struct FilterParser {
    tokens: Vec<String>,
    position: usize,
}

impl FilterParser {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.position).map(String::as_str)
    }

    fn consume(&mut self) -> Option<String> {
        let token = self.tokens.get(self.position).cloned();
        self.position += usize::from(token.is_some());
        token
    }

    fn consume_keyword(&mut self, keyword: &str) -> bool {
        if self
            .peek()
            .is_some_and(|token| token.eq_ignore_ascii_case(keyword))
        {
            self.position += 1;
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Result<DisplayFilter, DisplayFilterError> {
        let mut left = self.parse_and()?;
        while self.consume_keyword("or") {
            left = DisplayFilter::Or(Box::new(left), Box::new(self.parse_and()?));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<DisplayFilter, DisplayFilterError> {
        let mut left = self.parse_unary()?;
        while self.consume_keyword("and") {
            left = DisplayFilter::And(Box::new(left), Box::new(self.parse_unary()?));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<DisplayFilter, DisplayFilterError> {
        if self.consume_keyword("not") {
            return Ok(DisplayFilter::Not(Box::new(self.parse_unary()?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<DisplayFilter, DisplayFilterError> {
        if self.consume_keyword("(") {
            let expression = self.parse_or()?;
            if !self.consume_keyword(")") {
                return Err(DisplayFilterError("missing closing ')'".into()));
            }
            return Ok(expression);
        }
        let field = self
            .consume()
            .ok_or_else(|| DisplayFilterError("expected a filter term".into()))?;
        if is_protocol_keyword(&field)
            && self.peek().is_none_or(|token| {
                token == ")"
                    || token.eq_ignore_ascii_case("and")
                    || token.eq_ignore_ascii_case("or")
            })
        {
            return Ok(DisplayFilter::Protocol(field.to_ascii_uppercase()));
        }
        let operator = self
            .consume()
            .ok_or_else(|| DisplayFilterError("expected an operator after filter field".into()))?;
        let value = self
            .consume()
            .ok_or_else(|| DisplayFilterError("expected a value after '=='".into()))?;
        if let Some(numeric_field) = numeric_field(&field) {
            let comparison = match operator.as_str() {
                "==" => NumericComparison::Equal,
                ">" => NumericComparison::GreaterThan,
                ">=" => NumericComparison::GreaterOrEqual,
                "<" => NumericComparison::LessThan,
                "<=" => NumericComparison::LessOrEqual,
                _ => {
                    return Err(DisplayFilterError(
                        "numeric fields use ==, >, >=, <, or <= comparisons".into(),
                    ));
                }
            };
            return value
                .parse()
                .map(|value| DisplayFilter::Numeric {
                    field: numeric_field,
                    comparison,
                    value,
                })
                .map_err(|_| {
                    DisplayFilterError("numeric comparison values must be unsigned integers".into())
                });
        }
        if operator != "==" {
            return Err(DisplayFilterError(
                "this field only supports the == operator".into(),
            ));
        }
        match field.as_str() {
            "protocol" => Ok(DisplayFilter::Protocol(value.to_ascii_uppercase())),
            "ip.addr" => Ok(DisplayFilter::Address(value)),
            "port" => value
                .parse()
                .map(DisplayFilter::Port)
                .map_err(|_| DisplayFilterError("port must be a number".into())),
            "contains" => Ok(DisplayFilter::Contains(value.to_ascii_lowercase())),
            _ => Err(DisplayFilterError(
                "use protocol == TLS, ip.addr == 1.2.3.4, port == 443, or contains == text; combine terms with and, or, not, and parentheses".into(),
            )),
        }
    }
}

fn numeric_field(value: &str) -> Option<NumericField> {
    match value {
        "frame.number" => Some(NumericField::FrameNumber),
        "frame.length" => Some(NumericField::FrameLength),
        "tcp.seq" => Some(NumericField::TcpSequence),
        "tcp.ack" => Some(NumericField::TcpAcknowledgement),
        "dns.answers" => Some(NumericField::DnsAnswers),
        _ => None,
    }
}

fn is_protocol_keyword(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "eth"
            | "vlan"
            | "arp"
            | "icmp"
            | "icmpv6"
            | "tcp"
            | "udp"
            | "dns"
            | "dhcp"
            | "tls"
            | "http"
            | "ipv4"
            | "ipv6"
    )
}

#[cfg(test)]
mod tests {
    use crate::dissect::dissect;

    use super::DisplayFilter;

    #[test]
    fn filters_by_ipv4_address() {
        let mut bytes = vec![0; 14 + 20 + 8];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[23] = 17;
        bytes[26..30].copy_from_slice(&[203, 0, 113, 10]);
        bytes[30..34].copy_from_slice(&[8, 8, 8, 8]);
        let packet = dissect(1, 0, bytes);
        assert!(
            DisplayFilter::parse("ip.addr == 203.0.113.10")
                .expect("valid filter")
                .expect("nonempty filter")
                .matches(&packet)
        );
    }

    #[test]
    fn combines_filter_terms() {
        let mut bytes = vec![0; 14 + 20 + 8];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[23] = 17;
        bytes[34..36].copy_from_slice(&53_u16.to_be_bytes());
        let packet = dissect(1, 0, bytes);
        let filter = DisplayFilter::parse("protocol == UDP and port == 53")
            .expect("valid filter")
            .expect("nonempty filter");
        assert!(filter.matches(&packet));
    }

    #[test]
    fn supports_parentheses_and_operator_precedence() {
        let mut bytes = vec![0; 14 + 20 + 8];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[23] = 17;
        bytes[34..36].copy_from_slice(&53_u16.to_be_bytes());
        let packet = dissect(1, 0, bytes);
        let grouped = DisplayFilter::parse("(protocol == TCP or protocol == UDP) and port == 53")
            .expect("valid grouped filter")
            .expect("nonempty filter");
        assert!(grouped.matches(&packet));
        let precedence = DisplayFilter::parse("protocol == TCP or protocol == UDP and port == 53")
            .expect("valid precedence filter")
            .expect("nonempty filter");
        assert!(precedence.matches(&packet));
        assert!(DisplayFilter::parse("(protocol == UDP").is_err());
    }

    #[test]
    fn accepts_bare_protocol_filter_names() {
        let mut bytes = vec![0; 14 + 20 + 8];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[23] = 17;
        let packet = dissect(1, 0, bytes);
        let filter = DisplayFilter::parse("udp")
            .expect("valid bare protocol")
            .expect("nonempty filter");
        assert!(filter.matches(&packet));
    }

    #[test]
    fn filters_numeric_frame_fields() {
        let mut bytes = vec![0; 14 + 20 + 8];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[23] = 17;
        let packet = dissect(7, 0, bytes);
        let number = DisplayFilter::parse("frame.number >= 7")
            .expect("valid numeric filter")
            .expect("nonempty filter");
        let length = DisplayFilter::parse("frame.length > 40")
            .expect("valid numeric filter")
            .expect("nonempty filter");
        assert!(number.matches(&packet));
        assert!(length.matches(&packet));
    }
}

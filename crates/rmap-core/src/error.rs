use std::fmt;

/// Error returned when user input (targets, port specs) cannot be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The input was empty or only whitespace.
    Empty,
    /// An IP address, hostname or CIDR block was not valid.
    InvalidTarget(String),
    /// A CIDR prefix length was out of range for its address family.
    InvalidPrefix { input: String, max: u8 },
    /// A port number was outside `1..=65535`; carries what was given.
    PortOutOfRange(u32),
    /// A port range had its start greater than its end.
    InvalidPortRange { start: u16, end: u16 },
    /// A free-form component could not be understood.
    InvalidPort(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "input is empty"),
            ParseError::InvalidTarget(s) => write!(f, "invalid target: {s}"),
            ParseError::InvalidPrefix { input, max } => {
                write!(f, "invalid prefix length in {input} (max {max})")
            }
            ParseError::PortOutOfRange(p) => {
                write!(f, "port {p} is out of range (valid: 1-65535)")
            }
            ParseError::InvalidPortRange { start, end } => {
                write!(f, "invalid port range {start}-{end} (start > end)")
            }
            ParseError::InvalidPort(s) => write!(f, "invalid port specification: {s}"),
        }
    }
}

impl std::error::Error for ParseError {}

use std::{error::Error, fmt, io};

#[derive(Debug)]
pub(super) enum TelemetryError {
    Io {
        operation: &'static str,
        source: io::Error,
    },
    Malformed(&'static str),
    Unavailable(&'static str),
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, source } => write!(f, "{operation}: {source}"),
            Self::Malformed(field) => write!(f, "invalid or missing {field}"),
            Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

impl Error for TelemetryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

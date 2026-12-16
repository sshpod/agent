use std::io::Read;

use russh::keys::PublicKey;

use super::{
    SshError,
    identity::{AnchoredPath, open_regular},
};

const MAX_FILE_BYTES: u64 = 1_048_576;
const MAX_LINE_BYTES: usize = 8192;

pub(super) fn read(target: &AnchoredPath) -> Result<Vec<PublicKey>, SshError> {
    let path = target.full_path();
    let file = open_regular(target)?;
    let mut text = String::new();
    let bytes = file
        .take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| SshError::access(&path, error))?;
    if u64::try_from(bytes).map_or(true, |bytes| bytes > MAX_FILE_BYTES) {
        return Err(SshError::InvalidFile {
            path,
            reason: "authorized_keys exceeds 1 MiB",
        });
    }
    let keys = parse(&text)?;
    if keys.is_empty() {
        return Err(SshError::InvalidFile {
            path,
            reason: "no authorized keys found",
        });
    }
    Ok(keys)
}

fn parse(text: &str) -> Result<Vec<PublicKey>, SshError> {
    let mut keys = Vec::new();
    // Split only on LF so CR and other control characters are checked explicitly.
    for (index, line) in text.split('\n').enumerate() {
        let invalid = |reason| SshError::InvalidKey {
            line: index + 1,
            reason,
        };
        if let Some((algorithm, blob)) = parse_line(line).map_err(invalid)? {
            let key = PublicKey::from_openssh(&format!("{algorithm} {blob}"))
                .map_err(|_| invalid("cannot decode SSH public key"))?;
            keys.push(key);
        }
    }
    Ok(keys)
}

fn parse_line(line: &str) -> Result<Option<(&str, &str)>, &'static str> {
    if line.len() > MAX_LINE_BYTES || line.chars().any(|ch| ch.is_control() && ch != '\t') {
        return Err("line exceeds 8192 bytes or contains a control character");
    }
    let line = line.trim_start_matches([' ', '\t']);
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }

    let mut fields = line.split_ascii_whitespace();
    let algorithm = fields.next().ok_or("missing public key type")?;
    let blob = fields.next().ok_or("missing public key data")?;
    let valid_payload: fn(&str, &[u8]) -> bool = match algorithm {
        "ssh-ed25519" => |_, wire| {
            let mut wire = wire;
            field(&mut wire).is_some_and(|key| key.len() == 32) && wire.is_empty()
        },
        "ssh-rsa" => |_, wire| {
            let mut wire = wire;
            positive_mpint(&mut wire) && positive_mpint(&mut wire) && wire.is_empty()
        },
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => ecdsa,
        _ => return Err("unsupported public key type or authorized_keys options"),
    };
    let data = decode(blob).ok_or("invalid public key base64")?;
    let mut wire = data.as_slice();
    if field(&mut wire) != Some(algorithm.as_bytes()) || !valid_payload(algorithm, wire) {
        return Err("invalid SSH public key wire structure");
    }
    Ok(Some((algorithm, blob)))
}

fn ecdsa(algorithm: &str, mut wire: &[u8]) -> bool {
    let Some(curve) = algorithm.strip_prefix("ecdsa-sha2-") else {
        return false;
    };
    let point_length = match curve {
        "nistp256" => 65,
        "nistp384" => 97,
        "nistp521" => 133,
        _ => return false,
    };
    field(&mut wire) == Some(curve.as_bytes())
        && field(&mut wire)
            .is_some_and(|point| point.first() == Some(&4) && point.len() == point_length)
        && wire.is_empty()
}

fn field<'a>(wire: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, rest) = wire.split_first_chunk::<4>()?;
    let (value, trailing) =
        rest.split_at_checked(usize::try_from(u32::from_be_bytes(*size)).ok()?)?;
    *wire = trailing;
    Some(value)
}

fn positive_mpint(wire: &mut &[u8]) -> bool {
    match field(wire) {
        Some([0, next, ..]) => next & 0x80 != 0,
        Some([first, ..]) => (1..=127).contains(first),
        _ => false,
    }
}

// Decode only the RFC 4648 alphabet and reject alternate encodings with stray padding bits.
fn decode(encoded: &str) -> Option<Vec<u8>> {
    let data = encoded.trim_end_matches('=');
    let padding = encoded.len() - data.len();
    let tail = data.len() % 4;
    if tail == 1 || (padding != 0 && (tail == 0 || padding != 4 - tail)) {
        return None;
    }
    let mut decoded = Vec::with_capacity(data.len() * 3 / 4);
    let mut buffer = 0u8;
    let mut bits = 0u8;
    for byte in data.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push((buffer << (6 - bits)) | (digit >> bits));
        }
        buffer = digit;
    }
    (buffer & ((1 << bits) - 1) == 0).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = include_str!("../../tests/fixtures/ed25519.pub");

    #[test]
    fn parses_keys_comments_and_field_separators() -> Result<(), SshError> {
        assert_eq!(
            parse(&format!("# comment\n\t\n\t{} extra\n{KEY}", KEY.trim_end()))?.len(),
            2
        );
        assert_eq!(parse(&KEY.replace(' ', "\t"))?.len(), 1);
        Ok(())
    }

    #[test]
    fn rejects_options_controls_and_malformed_wire() {
        let key = KEY.trim_end();
        for invalid in [
            format!("restrict {key}"),
            format!(r#"command="echo hello",no-pty {key}"#),
            format!("{key}\r"),
            format!("{key}\u{1b}"),
            format!("# comment\u{85}\n{key}"),
            key.replacen("ssh-ed25519", "ssh-rsa", 1),
            "ssh-ed25519 AAA= comment".into(),
            "ssh-ed25519 A!A".into(),
            "ssh-ed25519".into(),
        ] {
            assert!(
                matches!(parse(&invalid), Err(SshError::InvalidKey { line: 1, .. })),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn accepts_only_well_formed_base64() {
        assert_eq!(decode("Zg==").as_deref(), Some(b"f".as_slice()));
        assert_eq!(decode("Zm8").as_deref(), Some(b"fo".as_slice()));
        assert_eq!(decode("Zm9v").as_deref(), Some(b"foo".as_slice()));
        for invalid in ["Zg=", "Zg===", "Zg=Z", "Zh", "Zm9=", "A"] {
            assert!(decode(invalid).is_none(), "{invalid}");
        }
    }
}

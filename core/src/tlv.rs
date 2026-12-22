//! Minimal BER-TLV, as the OpenPGP card uses it (1–2 byte tag, length up to 0xFFFF).

use crate::CoreError;

pub(crate) struct Tlv<'a> {
    pub tag: u16,
    pub constructed: bool,
    pub value: &'a [u8],
}

/// Reads all TLV objects at one level.
pub(crate) fn parse(mut input: &[u8]) -> Result<Vec<Tlv<'_>>, CoreError> {
    let short = || CoreError::invalid("truncated TLV");
    let mut out = Vec::new();
    while let Some((&first, rest)) = input.split_first() {
        // 00 and FF are padding between objects.
        if first == 0x00 || first == 0xFF {
            input = rest;
            continue;
        }
        let (tag, rest) = if first & 0x1F == 0x1F {
            let (&second, rest) = rest.split_first().ok_or_else(short)?;
            (u16::from(first) << 8 | u16::from(second), rest)
        } else {
            (u16::from(first), rest)
        };
        let (&l0, rest) = rest.split_first().ok_or_else(short)?;
        let (len, rest) = match l0 {
            0..=0x7F => (usize::from(l0), rest),
            0x81 => {
                let (&l, rest) = rest.split_first().ok_or_else(short)?;
                (usize::from(l), rest)
            }
            0x82 => {
                if rest.len() < 2 {
                    return Err(short());
                }
                (usize::from(rest[0]) << 8 | usize::from(rest[1]), &rest[2..])
            }
            _ => return Err(CoreError::invalid("unsupported TLV length")),
        };
        if rest.len() < len {
            return Err(short());
        }
        let (value, rest) = rest.split_at(len);
        out.push(Tlv {
            tag,
            constructed: first & 0x20 != 0,
            value,
        });
        input = rest;
    }
    Ok(out)
}

/// How deep to search inside constructed objects. Real card data (6E → 73 → C5) is three levels;
/// the limit stops a hostile card from overflowing the stack (an abort, not an error Swift can
/// catch).
const MAX_DEPTH: usize = 8;

/// Finds the first object with the tag, including inside constructed objects.
pub(crate) fn find(input: &[u8], tag: u16) -> Result<Option<&[u8]>, CoreError> {
    find_at(input, tag, 0)
}

fn find_at(input: &[u8], tag: u16, depth: usize) -> Result<Option<&[u8]>, CoreError> {
    if depth > MAX_DEPTH {
        return Err(CoreError::invalid("TLV nested too deeply"));
    }
    for tlv in parse(input)? {
        if tlv.tag == tag {
            return Ok(Some(tlv.value));
        }
        if tlv.constructed {
            if let Some(v) = find_at(tlv.value, tag, depth + 1)? {
                return Ok(Some(v));
            }
        }
    }
    Ok(None)
}

/// Encodes one TLV object.
pub(crate) fn encode(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 5);
    if tag > 0xFF {
        out.push((tag >> 8) as u8);
    }
    out.push(tag as u8);
    match value.len() {
        n @ 0..=0x7F => out.push(n as u8),
        n @ 0x80..=0xFF => out.extend_from_slice(&[0x81, n as u8]),
        n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_lengths() {
        assert_eq!(encode(0x86, &[1, 2]), [0x86, 0x02, 1, 2]);
        assert_eq!(encode(0x7F49, &[9]), [0x7F, 0x49, 0x01, 9]);
        assert_eq!(encode(0xA6, &[0; 0x85])[..3], [0xA6, 0x81, 0x85]);
        assert_eq!(encode(0xA6, &[0; 0x123])[..4], [0xA6, 0x82, 0x01, 0x23]);
    }

    #[test]
    fn parse_nested_and_two_byte_tags() {
        let inner = encode(0x7F49, &encode(0x86, &[0xAA; 3]));
        let outer = encode(0xA6, &inner);
        assert_eq!(find(&outer, 0x86).unwrap(), Some(&[0xAA; 3][..]));
        assert_eq!(find(&outer, 0x99).unwrap(), None);
    }

    #[test]
    fn deep_nesting_is_an_error_not_a_crash() {
        let mut data = encode(0x86, &[1]);
        for _ in 0..4 {
            data = encode(0xA6, &data);
        }
        assert_eq!(find(&data, 0x86).unwrap(), Some(&[1][..]));
        // Many thousands of levels, as a hostile card might send.
        let mut deep = vec![0xA6, 0x00];
        for _ in 0..20_000 {
            let mut outer = vec![0xA6, 0x82, (deep.len() >> 8) as u8, deep.len() as u8];
            if deep.len() > 0xFFFF {
                break;
            }
            outer.extend_from_slice(&deep);
            deep = outer;
        }
        assert!(find(&deep, 0x86).is_err());
    }

    #[test]
    fn truncated_is_an_error() {
        assert!(parse(&[0x4F, 0x05, 1, 2]).is_err());
        assert!(parse(&[0x5F]).is_err());
    }
}

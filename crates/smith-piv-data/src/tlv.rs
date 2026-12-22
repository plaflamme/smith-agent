//! Minimal definite-form BER-TLV parser and encoder for PIV data objects
//! (such as Cardholder Iris Images `0x5fc121`).

use crate::error::PivDataError;

/// A single parsed BER-TLV tag/value pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BerTlv<'a> {
    pub(crate) tag: &'a [u8],
    pub(crate) value: &'a [u8],
}

/// Iterator over sequential BER-TLV elements in a byte slice.
pub(crate) struct BerTlvIter<'a> {
    rest: &'a [u8],
}

/// Iterate over sequential definite-form BER-TLV elements in `input`.
#[must_use]
pub(crate) const fn iter_ber_tlv(input: &[u8]) -> BerTlvIter<'_> {
    BerTlvIter { rest: input }
}

impl<'a> Iterator for BerTlvIter<'a> {
    type Item = Result<BerTlv<'a>, PivDataError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        match parse_ber_tlv(self.rest) {
            Ok((tlv, remaining)) => {
                self.rest = remaining;
                Some(Ok(tlv))
            }
            Err(err) => {
                self.rest = &[];
                Some(Err(err))
            }
        }
    }
}

/// Validate a single BER-TLV tag at the start of `input`, returning its byte length.
fn parse_ber_tag(input: &[u8]) -> Result<usize, PivDataError> {
    if input.is_empty() {
        return Err(PivDataError::InvalidPivData(
            "unexpected EOF in BER-TLV tag".into(),
        ));
    }

    // Single-byte or high-tag-number form.
    if (input[0] & 0x1F) == 0x1F {
        let mut idx = 1;
        loop {
            let Some(&byte) = input.get(idx) else {
                return Err(PivDataError::InvalidPivData(
                    "truncated BER-TLV high-tag-number tag".into(),
                ));
            };
            // Per X.690 §8.1.2.4.2, the first subsequent octet cannot be 0x80
            // (leading zero bits in base-128 encoding).
            if idx == 1 && byte == 0x80 {
                return Err(PivDataError::InvalidPivData(
                    "invalid BER-TLV high-tag-number encoding".into(),
                ));
            }
            idx += 1;
            if (byte & 0x80) == 0 {
                return Ok(idx);
            }
        }
    }
    Ok(1)
}

/// Parse a single BER-TLV element using definite-form length encoding
/// (short form `<= 127`, or `0x81`/`0x82` + 1–2 big-endian length bytes).
///
/// Supports both single-byte tags and BER high-tag-number multi-byte tags.
///
/// # Errors
///
/// Returns [`PivDataError::InvalidPivData`] if the tag, length, or value is
/// malformed, truncated, or uses an unsupported length encoding.
pub(crate) fn parse_ber_tlv(input: &[u8]) -> Result<(BerTlv<'_>, &'_ [u8]), PivDataError> {
    let tag_len = parse_ber_tag(input)?;

    let (tag, after_tag) = input.split_at(tag_len);
    let Some(&len_first) = after_tag.first() else {
        return Err(PivDataError::InvalidPivData(
            "truncated BER-TLV length byte".into(),
        ));
    };

    let (val_len, len_field_len) = match len_first {
        0x00..=0x7F => (usize::from(len_first), 1),
        0x81 => {
            let Some(&b1) = after_tag.get(1) else {
                return Err(PivDataError::InvalidPivData(
                    "truncated 1-byte BER-TLV length".into(),
                ));
            };
            (usize::from(b1), 2)
        }
        0x82 => {
            let (Some(&b1), Some(&b2)) = (after_tag.get(1), after_tag.get(2)) else {
                return Err(PivDataError::InvalidPivData(
                    "truncated 2-byte BER-TLV length".into(),
                ));
            };
            (usize::from(u16::from_be_bytes([b1, b2])), 3)
        }
        0x80 => {
            return Err(PivDataError::InvalidPivData(
                "indefinite BER-TLV length is not supported".into(),
            ));
        }
        other => {
            return Err(PivDataError::InvalidPivData(format!(
                "unsupported BER-TLV length prefix 0x{other:02x}"
            )));
        }
    };

    let after_len = &after_tag[len_field_len..];
    if after_len.len() < val_len {
        return Err(PivDataError::InvalidPivData(format!(
            "truncated BER-TLV value: expected {val_len} bytes, got {}",
            after_len.len()
        )));
    }

    let (value, rest) = after_len.split_at(val_len);
    Ok((BerTlv { tag, value }, rest))
}

/// Encode a single BER-TLV element using definite-form length encoding
/// (short form `<= 127`, or `0x81`/`0x82` + 1–2 big-endian length bytes).
///
/// # Errors
///
/// Returns [`PivDataError::InvalidPivData`] if `tag` is not a single
/// well-formed BER-TLV tag or `value` exceeds 65,535 bytes.
pub(crate) fn encode_ber_tlv(tag: &[u8], value: &[u8]) -> Result<Vec<u8>, PivDataError> {
    let parsed_tag_len = parse_ber_tag(tag)?;
    if parsed_tag_len != tag.len() {
        return Err(PivDataError::InvalidPivData(
            "BER-TLV tag contains trailing bytes".into(),
        ));
    }
    let len_header_cap = if value.len() <= 0x7F {
        1
    } else if value.len() <= 0xFF {
        2
    } else {
        3
    };
    let mut out = Vec::with_capacity(tag.len() + len_header_cap + value.len());
    out.extend_from_slice(tag);
    if value.len() <= 0x7F {
        let len = u8::try_from(value.len()).map_err(|_| {
            PivDataError::InvalidPivData("BER-TLV short length does not fit in u8".into())
        })?;
        out.push(len);
    } else if value.len() <= 0xFF {
        let len = u8::try_from(value.len()).map_err(|_| {
            PivDataError::InvalidPivData("BER-TLV 1-byte length does not fit in u8".into())
        })?;
        out.push(0x81);
        out.push(len);
    } else {
        let len = u16::try_from(value.len()).map_err(|_| {
            PivDataError::InvalidPivData(format!(
                "BER-TLV value exceeds maximum 2-byte length (65535): got {}",
                value.len()
            ))
        })?;
        out.push(0x82);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(value);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_short_long_and_high_tag_number_elements() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&encode_ber_tlv(&[0xC1], &[1, 2, 3]).unwrap());
        buf.extend_from_slice(&encode_ber_tlv(&[0x9F, 0x20], &[0xDE, 0xAD]).unwrap());
        buf.extend_from_slice(&encode_ber_tlv(&[0xDF, 0x81, 0x01], &[0x55; 140]).unwrap());
        buf.extend_from_slice(&encode_ber_tlv(&[0xC9], &[0x77; 300]).unwrap());

        let items: Vec<BerTlv<'_>> = iter_ber_tlv(&buf).map(Result::unwrap).collect();
        assert_eq!(items.len(), 4);
        assert_eq!(
            items[0],
            BerTlv {
                tag: &[0xC1],
                value: &[1, 2, 3]
            }
        );
        assert_eq!(
            items[1],
            BerTlv {
                tag: &[0x9F, 0x20],
                value: &[0xDE, 0xAD]
            }
        );
        assert_eq!(items[2].tag, &[0xDF, 0x81, 0x01]);
        assert_eq!(items[2].value.len(), 140);
        assert_eq!(items[3].tag, &[0xC9]);
        assert_eq!(items[3].value.len(), 300);
    }

    #[test]
    fn rejects_invalid_ber_tlv_encodings() {
        // Empty input.
        assert!(parse_ber_tlv(&[]).is_err());

        // Indefinite length (0x80) and unsupported 3-byte length (0x83).
        assert!(parse_ber_tlv(&[0xE1, 0x80, 0x00, 0x00]).is_err());
        assert!(parse_ber_tlv(&[0xE1, 0x83, 0x00, 0x00, 0x01, 0x00]).is_err());

        // Truncated length and value.
        assert!(parse_ber_tlv(&[0xE1]).is_err());
        assert!(parse_ber_tlv(&[0xE1, 0x81]).is_err());
        assert!(parse_ber_tlv(&[0xE1, 0x82, 0x01]).is_err());
        assert!(parse_ber_tlv(&[0xE1, 0x04, 0x01, 0x02]).is_err());

        // Truncated and invalid high-tag-number tags.
        assert!(parse_ber_tlv(&[0x9F]).is_err());
        assert!(parse_ber_tlv(&[0x9F, 0x81]).is_err());
        assert!(parse_ber_tlv(&[0x9F, 0x80, 0x01, 0x00]).is_err());

        // Empty tag or oversized value on encode.
        assert!(encode_ber_tlv(&[], &[1]).is_err());
        assert!(encode_ber_tlv(&[0xC1], &vec![0u8; 65_536]).is_err());
    }
}

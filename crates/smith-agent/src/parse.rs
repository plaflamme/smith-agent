use std::time::Duration;

/// Parse and validate a GPG version string (for example `2.4.9` or `2.5.1-beta1`).
pub fn parse_gpg_version(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("GPG version cannot be empty".to_owned());
    }
    if s.bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!(
            "invalid GPG version '{s}': must not contain whitespace or control characters"
        ));
    }

    let mut parts = s.splitn(3, '.');
    let (Some(major), Some(minor), Some(micro_and_rest)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(format!(
            "invalid GPG version '{s}': expected major.minor.micro (for example 2.4.9)"
        ));
    };

    if major.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || major.parse::<u32>().is_err()
        || minor.is_empty()
        || !minor.bytes().all(|b| b.is_ascii_digit())
        || minor.parse::<u32>().is_err()
    {
        return Err(format!(
            "invalid GPG version '{s}': expected major.minor.micro (for example 2.4.9)"
        ));
    }

    let micro_end = micro_and_rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(micro_and_rest.len());
    let micro = &micro_and_rest[..micro_end];
    if micro.is_empty() || micro.parse::<u32>().is_err() {
        return Err(format!(
            "invalid GPG version '{s}': expected major.minor.micro (for example 2.4.9)"
        ));
    }

    Ok(s.to_owned())
}

/// Parse a human-friendly duration string into a [`Duration`].
///
/// Supports `0`, bare seconds (e.g. `300`), and combinations of `h`, `m`, and `s`
/// suffixes (e.g. `30s`, `10m`, `1h`, `1h30m`).
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("duration cannot be empty".to_owned());
    }

    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = s
            .parse()
            .map_err(|_| format!("invalid duration '{s}': value too large"))?;
        return Ok(Duration::from_secs(secs));
    }

    let mut total_secs: u64 = 0;
    let mut rest = s;
    while !rest.is_empty() {
        let digit_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digit_end == 0 {
            return Err(format!("invalid duration '{s}'"));
        }
        let value: u64 = rest[..digit_end]
            .parse()
            .map_err(|_| format!("invalid duration '{s}': value too large"))?;
        rest = &rest[digit_end..];
        let mut chars = rest.chars();
        let Some(unit) = chars.next() else {
            return Err(format!("invalid duration '{s}': missing unit suffix"));
        };
        let multiplier: u64 = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            _ => return Err(format!("invalid duration '{s}': unsupported unit '{unit}'")),
        };
        let part = value
            .checked_mul(multiplier)
            .ok_or_else(|| format!("invalid duration '{s}': value too large"))?;
        total_secs = total_secs
            .checked_add(part)
            .ok_or_else(|| format!("invalid duration '{s}': value too large"))?;
        rest = chars.as_str();
    }

    Ok(Duration::from_secs(total_secs))
}

#[cfg(test)]
mod tests {
    use super::{parse_duration, parse_gpg_version};
    use std::time::Duration;

    #[test]
    fn parse_duration_accepts_valid_inputs() {
        assert_eq!(parse_duration("0"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("0s"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("0m"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("0h"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("30"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("300"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("10m"), Ok(Duration::from_mins(10)));
        assert_eq!(parse_duration("30m"), Ok(Duration::from_mins(30)));
        assert_eq!(parse_duration("2h"), Ok(Duration::from_hours(2)));
        assert_eq!(parse_duration("1h30m"), Ok(Duration::from_mins(90)));
        assert_eq!(parse_duration("1h30m15s"), Ok(Duration::from_secs(5415)));
        assert_eq!(parse_duration(" 45s "), Ok(Duration::from_secs(45)));
    }

    #[test]
    fn parse_duration_rejects_invalid_inputs() {
        for invalid in [
            "",
            "   ",
            "-5s",
            "-1",
            "+5s",
            "s",
            "m",
            "h",
            "5d",
            "10ms",
            "1.5m",
            "1h30",
            "abc",
            "18446744073709551615m",
            "999999999999999999999999h",
        ] {
            assert!(
                parse_duration(invalid).is_err(),
                "expected '{invalid}' to fail parsing"
            );
        }
    }

    #[test]
    fn parse_gpg_version_accepts_valid_and_rejects_invalid_inputs() {
        assert_eq!(parse_gpg_version("2.4.0"), Ok("2.4.0".to_owned()));
        assert_eq!(parse_gpg_version("2.4.9"), Ok("2.4.9".to_owned()));
        assert_eq!(
            parse_gpg_version("2.5.1-beta1"),
            Ok("2.5.1-beta1".to_owned())
        );
        assert_eq!(parse_gpg_version(" 2.4.9 "), Ok("2.4.9".to_owned()));

        for invalid in [
            "",
            "   ",
            "2",
            "2.4",
            "2.4.x",
            "a.b.c",
            "-2.4.0",
            "2.4.9 extra",
            "2.4.9\nOK",
        ] {
            assert!(
                parse_gpg_version(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }
}

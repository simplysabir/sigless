//! Converting between SOL amounts as text and lamports, without floating point.

const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
const DECIMAL_PLACES: usize = 9;

/// Parses an amount like `1`, `0.25`, or `1.000000001` into lamports.
pub fn parse_sol(text: &str) -> Result<u64, String> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let is_digits = |part: &str| part.chars().all(|character| character.is_ascii_digit());
    if whole.is_empty() && fraction.is_empty() || !is_digits(whole) || !is_digits(fraction) {
        return Err(format!("`{text}` is not a SOL amount"));
    }
    if fraction.len() > DECIMAL_PLACES {
        return Err(format!(
            "`{text}` has more than {DECIMAL_PLACES} decimal places"
        ));
    }

    let whole_sol: u64 = if whole.is_empty() {
        0
    } else {
        whole
            .parse()
            .map_err(|_| format!("`{text}` is too large"))?
    };
    let fraction_lamports: u64 = format!("{fraction:0<DECIMAL_PLACES$}")
        .parse()
        .map_err(|_| format!("`{text}` is not a SOL amount"))?;

    whole_sol
        .checked_mul(LAMPORTS_PER_SOL)
        .and_then(|lamports| lamports.checked_add(fraction_lamports))
        .filter(|lamports| *lamports > 0)
        .ok_or_else(|| format!("`{text}` must be more than 0 and fit in a u64 of lamports"))
}

/// Formats lamports as SOL, for example `1.5 SOL`.
#[must_use]
pub fn format_sol(lamports: u64) -> String {
    let whole = lamports / LAMPORTS_PER_SOL;
    let fraction = lamports % LAMPORTS_PER_SOL;
    if fraction == 0 {
        return format!("{whole} SOL");
    }
    let fraction = format!("{fraction:0>DECIMAL_PLACES$}");
    format!("{whole}.{} SOL", fraction.trim_end_matches('0'))
}

#[cfg(test)]
mod tests {
    use super::{format_sol, parse_sol};

    #[test]
    fn parses_whole_and_fractional_amounts() {
        assert_eq!(parse_sol("1"), Ok(1_000_000_000));
        assert_eq!(parse_sol("0.25"), Ok(250_000_000));
        assert_eq!(parse_sol(".5"), Ok(500_000_000));
        assert_eq!(parse_sol("2."), Ok(2_000_000_000));
        assert_eq!(parse_sol("0.000000001"), Ok(1));
    }

    #[test]
    fn rejects_bad_amounts() {
        for text in [
            "",
            ".",
            "0",
            "0.0",
            "-1",
            "1e9",
            "1.2.3",
            "0.0000000001",
            "abc",
            "99999999999999999999",
        ] {
            assert!(parse_sol(text).is_err(), "`{text}` should be rejected");
        }
    }

    #[test]
    fn formats_lamports_as_sol() {
        assert_eq!(format_sol(1_500_000_000), "1.5 SOL");
        assert_eq!(format_sol(2_000_000_000), "2 SOL");
        assert_eq!(format_sol(1), "0.000000001 SOL");
    }
}

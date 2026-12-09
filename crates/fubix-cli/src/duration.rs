//! Parses CLI durations with the historical fixed month and year lengths.
use std::time::Duration;

pub(crate) fn parse(text: &str) -> Result<Duration, ()> {
    let mut input = text.trim();
    if input == "0" {
        return Ok(Duration::ZERO);
    }
    if input.is_empty() {
        return Err(());
    }
    let mut nanos = 0u128;
    while !input.is_empty() {
        let end = input
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(input.len());
        let (number, rest) = input.split_at(end);
        let rest = rest.trim_start();
        let end = rest
            .find(|c: char| !c.is_alphabetic())
            .unwrap_or(rest.len());
        let (unit, remaining) = rest.split_at(end);
        let scale: u128 = match unit {
            "nanos" | "nsec" | "ns" => 1,
            "usec" | "us" | "µs" => 1_000,
            "millis" | "msec" | "ms" => 1_000_000,
            "seconds" | "second" | "secs" | "sec" | "s" => 1_000_000_000,
            "minutes" | "minute" | "min" | "mins" | "m" => 60_000_000_000,
            "hours" | "hour" | "hr" | "hrs" | "h" => 3_600_000_000_000,
            "days" | "day" | "d" => 86_400_000_000_000,
            "weeks" | "week" | "wk" | "wks" | "w" => 604_800_000_000_000,
            "months" | "month" | "M" => 2_630_016_000_000_000,
            "years" | "year" | "yr" | "yrs" | "y" => 31_557_600_000_000_000,
            _ => return Err(()),
        };
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        let whole: u128 = whole.parse().map_err(|_| ())?;
        nanos = nanos
            .checked_add(whole.checked_mul(scale).ok_or(())?)
            .ok_or(())?;
        if number.ends_with('.') {
            return Err(());
        }
        let fraction = fraction.trim_end_matches('0');
        if !fraction.is_empty() {
            let numerator = fraction
                .parse::<u128>()
                .map_err(|_| ())?
                .checked_mul(scale)
                .ok_or(())?;
            let divisor = 10u128
                .checked_pow(fraction.len().try_into().map_err(|_| ())?)
                .ok_or(())?;
            if numerator % divisor != 0 {
                return Err(());
            }
            nanos = nanos.checked_add(numerator / divisor).ok_or(())?;
        }
        input = remaining.trim_start();
    }
    Ok(Duration::new(
        (nanos / 1_000_000_000).try_into().map_err(|_| ())?,
        (nanos % 1_000_000_000).try_into().map_err(|_| ())?,
    ))
}

//! When a key or a certificate stops being valid, as the security reports need it (contract section 2, "ReportDated"): the `expiresAt` of
//! each, the epoch milliseconds of the last instant it is valid. Every date is read in UTC, and no other time zone is used. A port of
//! kemlock-core's `report_expiry.dart`, less the cards and identity documents (the Vault holds neither) and the PGP keys (it holds none).

/// The length of a day in milliseconds: the report counts whole days of this length
pub const DAY_MS: i64 = 86_400_000;

/// The latest `expiresAt` the engine reads: 9999-12-31T23:59:59.999Z
pub const MAX_EXPIRES_AT: i64 = 253_402_300_799_999;

/// The kinds of dated item, and how many whole days before the expiry an item of each is `expiring` (the contract's table)
pub const DATED_TYPES: [(&str, i64); 5] = [("card", 61), ("identity", 183), ("passport", 274), ("pgpKey", 60), ("sshKey", 60)];

/// The lead time of a dated item's `type`, or none for a type the engine does not know
pub fn lead_days(kind: &str) -> Option<i64> {
    DATED_TYPES.iter().find(|(name, _)| *name == kind).map(|(_, lead)| *lead)
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian), Howard Hinnant's algorithm
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a count of days since 1970-01-01
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `YYYY-MM-DD`, the UTC day that holds `ms` (epoch milliseconds): the `context` of an `expired` or `expiring` finding
pub fn utc_date_of(ms: i64) -> String {
    let (year, month, day) = civil_from_days(ms.div_euclid(DAY_MS));
    format!("{year:04}-{month:02}-{day:02}")
}

/// The last millisecond of the UTC day `text` names, `yyyy-mm-dd`: four digits, two, two and a real calendar day. None for any other
/// text.
pub fn expires_at_of_date(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let digits = |from: usize, to: usize| -> Option<i64> {
        let part = &bytes[from..to];
        part.iter().all(u8::is_ascii_digit).then(|| part.iter().fold(0, |number, digit| number * 10 + i64::from(digit - b'0')))
    };
    let (year, month, day) = (digits(0, 4)?, digits(5, 7)?, digits(8, 10)?);
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    Some((days_from_civil(year, month, day) + 1) * DAY_MS - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_is_read_strictly_and_ends_at_its_last_millisecond() {
        // The last millisecond of a day is the instant before the next one begins
        assert_eq!(expires_at_of_date("2026-12-31"), Some(1_798_761_599_999));
        assert_eq!(expires_at_of_date("2024-02-29"), Some(1_709_251_199_999));
        assert_eq!(expires_at_of_date("1970-01-01"), Some(DAY_MS - 1));
        assert_eq!(expires_at_of_date("9999-12-31"), Some(MAX_EXPIRES_AT));
        for bad in ["", "2026-1-01", "2026-13-01", "2026-00-10", "2026-02-29", "2026-04-31", "2026-02-00", "20261231", "2026/12/31", " 2026-12-31", "2026-12-31 ", "+026-12-31", "2026-12-3x", "２０２６-12-31"] {
            assert_eq!(expires_at_of_date(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_utc_day_of_a_time_reads_back() {
        assert_eq!(utc_date_of(1_798_761_599_999), "2026-12-31");
        assert_eq!(utc_date_of(1_798_761_600_000), "2027-01-01");
        assert_eq!(utc_date_of(MAX_EXPIRES_AT), "9999-12-31");
        assert_eq!(utc_date_of(0), "1970-01-01");
        assert_eq!(utc_date_of(1_709_251_199_999), "2024-02-29");
        for date in ["2000-02-29", "2026-12-05", "2100-03-01", "1999-12-31"] {
            assert_eq!(utc_date_of(expires_at_of_date(date).unwrap()), date);
        }
    }

    #[test]
    fn each_type_has_its_lead_time() {
        for (name, lead) in [("card", 61), ("identity", 183), ("passport", 274), ("pgpKey", 60), ("sshKey", 60)] {
            assert_eq!(lead_days(name), Some(lead), "{name}");
        }
        assert_eq!(lead_days("note"), None);
    }
}

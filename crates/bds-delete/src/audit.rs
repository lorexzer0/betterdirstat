//! Append-only audit log for every delete attempt.
//!
//! One JSON-line per attempt. The file lives at
//! `%LOCALAPPDATA%\BetterDirStat\delete.log` and is opened with
//! append-only semantics — concurrent processes can't race past each
//! other to corrupt it.

use crate::{DeleteDestination, DeleteError};
use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize)]
pub struct AuditEntry<'a> {
    /// ISO-8601 UTC timestamp.
    pub timestamp: String,
    pub canonical_path: &'a Path,
    pub size_bytes: u64,
    pub destination: DeleteDestination,
    /// `"ok"` on success, `"aborted"` on user cancel / permission
    /// failure, or `"error: <msg>"` for anything else.
    pub result: String,
}

/// Path to the audit log under `%LOCALAPPDATA%`. Creates the parent
/// directory if it doesn't exist.
pub fn log_path() -> Result<PathBuf, DeleteError> {
    let base = std::env::var_os("LOCALAPPDATA")
        .ok_or_else(|| DeleteError::Audit(std::io::Error::other("no LOCALAPPDATA")))?;
    let mut p = PathBuf::from(base);
    p.push("BetterDirStat");
    std::fs::create_dir_all(&p).map_err(DeleteError::Audit)?;
    p.push("delete.log");
    Ok(p)
}

/// Append one entry to the audit log. Best-effort: a write failure
/// doesn't propagate up to abort a delete that already happened, but
/// we do return the error so callers can log it.
pub fn append(entry: &AuditEntry<'_>) -> Result<(), DeleteError> {
    let path = log_path()?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(DeleteError::Audit)?;
    let line = serde_json::to_string(entry)
        .map_err(|e| DeleteError::Audit(std::io::Error::other(format!("json: {e}"))))?;
    writeln!(f, "{line}").map_err(DeleteError::Audit)?;
    Ok(())
}

/// Format the current time as ISO-8601 UTC.
pub fn now_iso8601() -> String {
    // We don't pull `chrono` for one timestamp. Use SystemTime and
    // do the math by hand. Format: 2026-05-14T22:11:30Z.
    let now = std::time::SystemTime::now();
    let dur = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let (year, month, day, hour, minute, second) = unix_to_ymdhms(secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Convert Unix seconds (UTC) to a calendar `(year, month, day, hour,
/// minute, second)` tuple. Standard "civil_from_days" algorithm by
/// Howard Hinnant. We accept tiny inaccuracy from leap seconds; this
/// is a log timestamp, not a financial system.
fn unix_to_ymdhms(secs: u64) -> (i32, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Days since 1970-01-01 → year-month-day via Hinnant's algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i32 + (era as i32) * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day, hour, minute, second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_to_ymdhms_known_values() {
        // Unix epoch = 1970-01-01T00:00:00Z
        assert_eq!(unix_to_ymdhms(0), (1970, 1, 1, 0, 0, 0));
        // 2024-01-01T00:00:00Z = 1_704_067_200
        assert_eq!(unix_to_ymdhms(1_704_067_200), (2024, 1, 1, 0, 0, 0));
        // 2026-05-10T11:34:56Z = 1_778_412_896 (verified against
        // `date -u -d @1778412896 +%FT%TZ` on a reference box).
        assert_eq!(unix_to_ymdhms(1_778_412_896), (2026, 5, 10, 11, 34, 56));
    }

    #[test]
    fn now_iso8601_has_correct_shape() {
        let s = now_iso8601();
        // YYYY-MM-DDTHH:MM:SSZ — 20 chars.
        assert_eq!(s.len(), 20);
        assert!(s.ends_with('Z'));
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[7..8], "-");
        assert_eq!(&s[10..11], "T");
        assert_eq!(&s[13..14], ":");
        assert_eq!(&s[16..17], ":");
    }
}

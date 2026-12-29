use chrono::{DateTime, Datelike, Local, Timelike};

/// 7 days x 48 half-hour slots (Mon-first), one ASCII digit per slot.
pub const SCHEDULE_LEN: usize = 336;

/// Validate that `s` is exactly 336 digits, none greater than `max_digit`.
pub fn validate_schedule(s: &str, max_digit: u8) -> anyhow::Result<()> {
    anyhow::ensure!(
        s.len() == SCHEDULE_LEN,
        "schedule must be {SCHEDULE_LEN} digits (7 days x 48 half-hour slots)"
    );
    anyhow::ensure!(
        s.bytes()
            .all(|b| b.is_ascii_digit() && b - b'0' <= max_digit),
        "schedule digits must be 0..={max_digit}"
    );
    Ok(())
}

/// Slot index 0..336 for a Monday-based weekday and minutes since midnight.
pub fn slot_index(weekday_mon0: usize, minutes: u32) -> usize {
    weekday_mon0.min(6) * 48 + (minutes.min(1439) / 30) as usize
}

/// Digit at a given weekday/minute. Out-of-range input reads as 0.
pub fn digit_at(s: &str, weekday_mon0: usize, minutes: u32) -> u8 {
    // shortcut: invalid-length schedules are treated as off; validated on save.
    s.as_bytes()
        .get(slot_index(weekday_mon0, minutes))
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .unwrap_or(0)
}

/// Digit at a local wall-clock time; None for invalid-length schedules.
pub fn slot_at(s: &str, local: &DateTime<Local>) -> Option<u8> {
    if s.len() != SCHEDULE_LEN {
        return None;
    }
    let weekday = local.weekday().num_days_from_monday() as usize;
    let minutes = local.hour() * 60 + local.minute();
    Some(digit_at(s, weekday, minutes))
}

/// True if `s` allows activity at `local`. Empty schedule means always on.
pub fn allowed_at(s: &str, local: &DateTime<Local>) -> bool {
    if s.is_empty() {
        return true;
    }
    matches!(slot_at(s, local), Some(d) if d > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn validation() {
        assert!(validate_schedule(&"1".repeat(336), 2).is_ok());
        assert!(validate_schedule(&"2".repeat(336), 1).is_err());
        assert!(validate_schedule(&"3".repeat(336), 2).is_err());
        assert!(validate_schedule(&"1".repeat(335), 2).is_err());
        assert!(validate_schedule(&"x".repeat(336), 2).is_err());
        assert!(validate_schedule("", 2).is_err());
    }

    #[test]
    fn slot_mapping_and_boundaries() {
        // Monday 00:00 -> slot 0; Sunday 23:30 -> slot 335
        let mut s = "0".repeat(336);
        let mut bytes = s.into_bytes();
        bytes[0] = b'1';
        bytes[335] = b'2';
        s = String::from_utf8(bytes).unwrap();
        assert_eq!(digit_at(&s, 0, 0), 1);
        assert_eq!(digit_at(&s, 0, 29), 1);
        assert_eq!(digit_at(&s, 0, 30), 0);
        assert_eq!(digit_at(&s, 6, 23 * 60 + 30), 2);
        assert_eq!(digit_at(&s, 6, 23 * 60 + 59), 2);
        assert_eq!(digit_at(&s, 0, 0), 1);
        // out-of-range weekday clamps
        assert_eq!(digit_at(&s, 9, 0), 0);
    }

    #[test]
    fn local_time_slot() {
        let mut digits = vec![b'0'; 336];
        digits[slot_index(2, 9 * 60 + 45)] = b'2'; // Wed 09:45
        let s = String::from_utf8(digits).unwrap();
        let t = Local.with_ymd_and_hms(2026, 12, 23, 9, 50, 0).unwrap(); // Wednesday
        assert_eq!(slot_at(&s, &t), Some(2));
        assert!(allowed_at(&s, &t));
        let off = Local.with_ymd_and_hms(2026, 12, 23, 10, 0, 0).unwrap();
        assert_eq!(slot_at(&s, &off), Some(0));
        assert!(!allowed_at(&s, &off));
        assert!(allowed_at("", &off));
        assert_eq!(slot_at("bad", &off), None);
    }
}

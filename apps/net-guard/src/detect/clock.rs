//! N9's jump (CLOCK_JUMP): the clock stepped by more than five minutes once it had been synchronised, or by more than a
//! day at any time. Certificates, tokens and logs all trust the clock. Suspend does not move it against boot time.

use super::{Detector, Needs};
use crate::config::Key;
use crate::event::Event;
use crate::guard::{Finding, Guard, Level, tactic};

pub const AFTER_SYNC: i64 = 300;
pub const ALWAYS: i64 = 86400;

/// "2 days", "3 hours", "12 minutes"
pub fn span(seconds: u64) -> String {
    let (n, unit) = match seconds {
        s if s >= 2 * 86400 => (s / 86400, "day"),
        s if s >= 2 * 3600 => (s / 3600, "hour"),
        s => (s / 60, "minute"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

pub struct Clock;

impl Detector for Clock {
    fn name(&self) -> &'static str {
        "clock"
    }

    fn keys(&self) -> &'static [Key] {
        &[Key::ClockJump]
    }

    fn needs(&self) -> Needs {
        Needs {
            clock: true,
            ..Needs::default()
        }
    }

    fn event(&mut self, guard: &mut Guard, event: &Event) {
        let &Event::ClockSet { seconds, synced } = event else {
            return;
        };
        let size = seconds.unsigned_abs();
        if !(size > ALWAYS as u64 || synced && size > AFTER_SYNC as u64) {
            return;
        }
        guard.finding(Finding {
            key: Key::ClockJump,
            level: Level::Normal,
            tactic: tactic::DEFENSE_IMPAIRMENT,
            text: format!(
                "The clock was set {} by {}",
                if seconds > 0 { "forward" } else { "back" },
                span(size)
            ),
            allow: None,
            subject: None,
            about: "",
            uuid: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::config;

    #[test]
    fn five_minutes_once_synced_a_day_at_any_time() {
        let mut g = Guard::seeded(config(&[Key::ClockJump]));
        let mut fire = |seconds, synced| {
            Clock.event(&mut g, &Event::ClockSet { seconds, synced });
            g.found.pop().map(|f| f.text)
        };
        assert_eq!(fire(200, true), None);
        assert_eq!(fire(3000, false), None);
        assert_eq!(
            fire(-3 * 86400, false).as_deref(),
            Some("The clock was set back by 3 days")
        );
        assert_eq!(
            fire(400, true).as_deref(),
            Some("The clock was set forward by 6 minutes")
        );
        assert_eq!(
            fire(7200, true).as_deref(),
            Some("The clock was set forward by 2 hours")
        );
    }
}

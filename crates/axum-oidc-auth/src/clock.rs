//! Deadlines that cannot overflow.
//!
//! A lifetime comes from the configuration, or from a provider, and `Instant + Duration`
//! panics when the sum does not fit. A lifetime that large means "never" for all purposes of this
//! crate.

use std::time::{Duration, Instant};

/// What a lifetime that does not fit is cut to: about 30 years, which is never in practice.
const FAR: Duration = Duration::from_secs(30 * 365 * 24 * 60 * 60);

/// The instant `ttl` after `now`, or a far instant if the sum does not fit.
pub(crate) fn deadline(now: Instant, ttl: Duration) -> Instant {
    now.checked_add(ttl)
        .or_else(|| now.checked_add(FAR))
        .unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadline_is_the_sum_if_it_fits() {
        let now = Instant::now();
        assert_eq!(
            deadline(now, Duration::from_secs(5)),
            now + Duration::from_secs(5)
        );
    }

    #[test]
    fn a_lifetime_that_does_not_fit_is_far_away_and_does_not_panic() {
        let now = Instant::now();
        let end = deadline(now, Duration::MAX);
        assert!(end > now + Duration::from_secs(365 * 24 * 60 * 60));
    }
}

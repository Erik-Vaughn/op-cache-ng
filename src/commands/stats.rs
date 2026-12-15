//! `op-cache stats`, which shows the cache's statistics.

use super::{Error, print, require_daemon};
use crate::config::Config;
use crate::protocol::Stats;

/// Show how many secrets are cached, their total size, and how many lookups
/// found one. This never starts a daemon.
pub async fn run(config: Config) -> Result<(), Error> {
    let mut session = require_daemon(&config).await?;
    let stats = session.stats().await.map_err(Error::Session)?;
    print(render(&stats).as_bytes())
}

/// `stats` as they're shown.
fn render(stats: &Stats) -> String {
    let Stats {
        entries,
        bytes,
        hits,
        misses,
    } = stats;
    let hit_rate = hit_rate(*hits, *misses);
    format!(
        "Cache Statistics:\n  \
         Entries:  {entries}\n  \
         Size:     {bytes} bytes\n  \
         Hits:     {hits}\n  \
         Misses:   {misses}\n  \
         Hit Rate: {hit_rate}\n"
    )
}

/// The share of lookups that found a value, as a percentage with one
/// decimal, or `n/a` before the first lookup, since `0.0%` would suggest
/// lookups that missed.
// Worked out in floating point, so no count can overflow. Counts past 2^53,
// far beyond any cache's, would only round the percentage.
fn hit_rate(hits: u64, misses: u64) -> String {
    if hits == 0 && misses == 0 {
        return "n/a".to_owned();
    }
    let (hits, misses) = (hits as f64, misses as f64);
    format!("{:.1}%", 100.0 * hits / (hits + misses))
}

#[cfg(test)]
mod tests {
    use super::{hit_rate, render};
    use crate::protocol::Stats;

    #[test]
    fn stats_are_shown_one_per_line() {
        let stats = Stats {
            entries: 2,
            bytes: 96,
            hits: 5,
            misses: 3,
        };

        assert_eq!(
            render(&stats),
            "Cache Statistics:\n  \
             Entries:  2\n  \
             Size:     96 bytes\n  \
             Hits:     5\n  \
             Misses:   3\n  \
             Hit Rate: 62.5%\n"
        );
    }

    #[test]
    fn hit_rate_is_a_percentage_with_one_decimal() {
        assert_eq!(hit_rate(1, 1), "50.0%");
        assert_eq!(hit_rate(2, 1), "66.7%");
        assert_eq!(hit_rate(0, 3), "0.0%");
        assert_eq!(hit_rate(3, 0), "100.0%");
    }

    #[test]
    fn hit_rate_before_any_lookup_is_not_given() {
        assert_eq!(hit_rate(0, 0), "n/a");
    }

    #[test]
    fn hit_rate_of_the_largest_counts_is_given() {
        assert_eq!(hit_rate(u64::MAX, u64::MAX), "50.0%");
    }
}

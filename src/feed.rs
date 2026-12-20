use std::collections::HashSet;
use std::ops::AddAssign;

use crate::domain::{parse_line, rule_text, Parsed};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FeedCounts {
    pub modifier_rules: usize,
    pub disabled_rules: usize,
    pub ip_literals: usize,
}

impl FeedCounts {
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }

    pub fn describe(&self) -> String {
        let parts = [
            ("modifier rules skipped", self.modifier_rules),
            ("rules disabled by $badfilter", self.disabled_rules),
            ("IP literals dropped", self.ip_literals),
        ];
        parts
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(label, count)| format!("{label}: {count}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl AddAssign for FeedCounts {
    fn add_assign(&mut self, other: Self) {
        self.modifier_rules += other.modifier_rules;
        self.disabled_rules += other.disabled_rules;
        self.ip_literals += other.ip_literals;
    }
}

#[derive(Debug, Default)]
pub struct Feed {
    pub keys: HashSet<String>,
    pub counts: FeedCounts,
}

pub fn parse_feed(text: &str, allow_wildcards: bool) -> Feed {
    let disabled: HashSet<String> = text
        .lines()
        .filter(|line| line.contains('$'))
        .filter_map(|line| match parse_line(line, allow_wildcards) {
            Parsed::BadFilter(target) => Some(target),
            _ => None,
        })
        .collect();
    let is_disabled = |line: &str| {
        !disabled.is_empty() && rule_text(line).is_some_and(|text| disabled.contains(&text))
    };

    let mut counts = FeedCounts::default();
    let mut keys = HashSet::new();

    for line in text.lines() {
        match parse_line(line, allow_wildcards) {
            Parsed::Block { .. } if is_disabled(line) => counts.disabled_rules += 1,
            Parsed::Block { entry, .. } => {
                keys.insert(entry.into_key());
            }
            Parsed::BadFilter(_) | Parsed::ModifierRule => counts.modifier_rules += 1,
            Parsed::IpLiteral => counts.ip_literals += 1,
            Parsed::Ignored => {}
        }
    }

    Feed { keys, counts }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(feed: &Feed) -> Vec<&str> {
        let mut keys: Vec<&str> = feed.keys.iter().map(String::as_str).collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn badfilter_alone_blocks_nothing() {
        for allow_wildcards in [true, false] {
            let feed = parse_feed("||pl.ua^$badfilter\n", allow_wildcards);
            assert!(feed.keys.is_empty());
            assert_eq!(feed.counts.modifier_rules, 1);
            assert_eq!(feed.counts.disabled_rules, 0);
        }
    }

    #[test]
    fn badfilter_cancels_the_matching_rule_in_the_same_feed() {
        let text = "||linksprf.com^\n||other.com^\n||LinksPrf.com^$badfilter\n";
        let wild = parse_feed(text, true);
        assert_eq!(keys(&wild), vec!["||other.com^"]);
        assert_eq!(wild.counts.disabled_rules, 1);
        assert_eq!(wild.counts.modifier_rules, 1);

        let flat = parse_feed(text, false);
        assert_eq!(keys(&flat), vec!["other.com"]);
    }

    #[test]
    fn badfilter_before_its_target_still_cancels_it() {
        let feed = parse_feed("||a.com^$badfilter\n||a.com^\n", false);
        assert!(feed.keys.is_empty());
    }

    #[test]
    fn badfilter_matches_rule_text_only() {
        let text = "||a.com^$badfilter\n0.0.0.0 a.com\n||b.com^$badfilter\n||b.com^$important\n\
                    c.com$badfilter\nc.com\n||c.com^\n";
        let feed = parse_feed(text, false);
        assert_eq!(keys(&feed), vec!["a.com", "b.com", "c.com"]);
        assert_eq!(feed.counts.disabled_rules, 1);

        let feed = parse_feed("c.com$badfilter\nc.com\n", false);
        assert!(feed.keys.is_empty());
    }

    #[test]
    fn badfilter_with_important_cancels_the_important_rule() {
        let feed = parse_feed("||a.com^$important\n||a.com^$important,badfilter\n", true);
        assert!(feed.keys.is_empty());
    }

    #[test]
    fn modifier_rules_and_ip_literals_are_counted_not_blocked() {
        let text = "||a.com^$dnsrewrite=1.2.3.4\n||b.com^$client=10.0.0.1\n||c.com^$important\n\
                    0.0.0.0 10.1.2.3\n10.9.8.7\n0.0.0.0 d.com\n";
        let feed = parse_feed(text, false);
        assert_eq!(keys(&feed), vec!["c.com", "d.com"]);
        assert_eq!(
            feed.counts,
            FeedCounts {
                modifier_rules: 2,
                ip_literals: 2,
                ..FeedCounts::default()
            }
        );
    }

    #[test]
    fn counts_describe_only_what_happened() {
        let counts = FeedCounts {
            modifier_rules: 5,
            ip_literals: 2,
            ..FeedCounts::default()
        };
        assert_eq!(
            counts.describe(),
            "modifier rules skipped: 5, IP literals dropped: 2"
        );
    }
}

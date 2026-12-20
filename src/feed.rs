use std::collections::HashSet;
use std::ops::AddAssign;

use crate::domain::{parent_domains, parse_line, rule_text, Entry, Parsed};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FeedCounts {
    pub modifier_rules: usize,
    pub disabled_rules: usize,
    pub ip_literals: usize,
    pub excepted_entries: usize,
    pub excepted_wildcards: usize,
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
            (
                "entries removed by the feed's exceptions",
                self.excepted_entries,
            ),
            (
                "wildcards demoted by the feed's exceptions",
                self.excepted_wildcards,
            ),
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
        self.excepted_entries += other.excepted_entries;
        self.excepted_wildcards += other.excepted_wildcards;
    }
}

#[derive(Debug, Default)]
pub struct Feed {
    pub keys: HashSet<String>,
    pub counts: FeedCounts,
}

struct Block {
    entry: Entry,
    important: bool,
}

#[derive(Default)]
struct Exceptions {
    domains: HashSet<String>,
    important_domains: HashSet<String>,
}

impl Exceptions {
    fn add(&mut self, domain: String, important: bool) {
        if important {
            self.important_domains.insert(domain.clone());
        }
        self.domains.insert(domain);
    }

    fn applying_to(&self, block: &Block) -> &HashSet<String> {
        if block.important {
            &self.important_domains
        } else {
            &self.domains
        }
    }
}

fn strict_parents(domains: &HashSet<String>) -> HashSet<&str> {
    domains.iter().flat_map(|d| parent_domains(d)).collect()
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
    let mut blocks: Vec<Block> = Vec::new();
    let mut exceptions = Exceptions::default();

    for line in text.lines() {
        match parse_line(line, allow_wildcards) {
            Parsed::Block { .. } if is_disabled(line) => counts.disabled_rules += 1,
            Parsed::Block { entry, important } => blocks.push(Block { entry, important }),
            Parsed::Exception { domain, important } if allow_wildcards && !is_disabled(line) => {
                exceptions.add(domain, important);
            }
            Parsed::BadFilter(_) | Parsed::ModifierRule => counts.modifier_rules += 1,
            Parsed::IpLiteral => counts.ip_literals += 1,
            Parsed::Exception { .. } | Parsed::Ignored => {}
        }
    }

    let keys = apply_exceptions(blocks, &exceptions, &mut counts);
    Feed { keys, counts }
}

fn apply_exceptions(
    blocks: Vec<Block>,
    exceptions: &Exceptions,
    counts: &mut FeedCounts,
) -> HashSet<String> {
    if exceptions.domains.is_empty() {
        return blocks.into_iter().map(|b| b.entry.into_key()).collect();
    }

    let above_any = strict_parents(&exceptions.domains);
    let above_important = strict_parents(&exceptions.important_domains);
    let mut keys = HashSet::with_capacity(blocks.len());

    for block in blocks {
        let excepted = exceptions.applying_to(&block);
        let domain = block.entry.domain();
        if excepted.contains(domain) || parent_domains(domain).any(|p| excepted.contains(p)) {
            counts.excepted_entries += 1;
            continue;
        }

        let above = if block.important {
            &above_important
        } else {
            &above_any
        };
        match block.entry {
            Entry::Wildcard(domain) if above.contains(domain.as_str()) => {
                counts.excepted_wildcards += 1;
                keys.insert(domain);
            }
            entry => {
                keys.insert(entry.into_key());
            }
        }
    }
    keys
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
    fn flattened_feed_ignores_exceptions() {
        let text = "||example.com^\n0.0.0.0 cdn.example.com\n@@||cdn.example.com^\n";
        let feed = parse_feed(text, false);
        assert_eq!(keys(&feed), vec!["cdn.example.com", "example.com"]);
        assert!(feed.counts.is_zero());
    }

    #[test]
    fn exception_demotes_the_feeds_own_parent_wildcard() {
        let text = "||example.com^\n0.0.0.0 ads.example.com\n||other.com^\n@@||cdn.example.com^\n";
        let feed = parse_feed(text, true);
        assert_eq!(
            keys(&feed),
            vec!["ads.example.com", "example.com", "||other.com^"]
        );
        assert_eq!(feed.counts.excepted_wildcards, 1);
        assert_eq!(feed.counts.excepted_entries, 0);
    }

    #[test]
    fn exception_removes_entries_at_or_below_it() {
        let text = "||cdn.example.com^\n0.0.0.0 a.cdn.example.com\n||b.cdn.example.com^\n\
                    0.0.0.0 keep.example.com\n@@||cdn.example.com^|\n";
        let feed = parse_feed(text, true);
        assert_eq!(keys(&feed), vec!["keep.example.com"]);
        assert_eq!(feed.counts.excepted_entries, 3);
    }

    #[test]
    fn important_block_outranks_a_plain_exception() {
        let text = "||example.com^$important\n||cdn.example.com^$important\n@@||cdn.example.com^\n";
        let feed = parse_feed(text, true);
        assert_eq!(keys(&feed), vec!["||cdn.example.com^", "||example.com^"]);
    }

    #[test]
    fn important_exception_outranks_an_important_block() {
        let text = "||example.com^$important\n@@||cdn.example.com^$important\n";
        let feed = parse_feed(text, true);
        assert_eq!(keys(&feed), vec!["example.com"]);
    }

    #[test]
    fn badfilter_cancels_an_exception() {
        let text = "||example.com^\n@@||cdn.example.com^\n@@||cdn.example.com^$badfilter\n";
        let feed = parse_feed(text, true);
        assert_eq!(keys(&feed), vec!["||example.com^"]);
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

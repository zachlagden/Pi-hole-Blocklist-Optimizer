use regex::Regex;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

const MAX_DOMAIN_LENGTH: usize = 253;

static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$",
    )
    .unwrap()
});

static IP_DOMAIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s+(\S+)$").unwrap());

pub fn validate_domain(domain: &str) -> bool {
    if domain.is_empty() || domain == "localhost" || domain.ends_with(".local") {
        return false;
    }
    if domain.len() > MAX_DOMAIN_LENGTH {
        return false;
    }
    let check = if let Some(stripped) = domain.strip_prefix("*.") {
        stripped
    } else {
        domain
    };
    DOMAIN_RE.is_match(check)
}

pub fn normalize_domain(domain: &str) -> String {
    domain.to_lowercase().trim_end_matches('.').to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Exact(String),
    Wildcard(String),
}

impl Entry {
    pub fn into_key(self) -> String {
        match self {
            Entry::Exact(d) => d,
            Entry::Wildcard(d) => format!("||{d}^"),
        }
    }

    pub fn from_key(key: &str) -> Entry {
        if is_wildcard_key(key) {
            Entry::Wildcard(key_domain(key).to_string())
        } else {
            Entry::Exact(key.to_string())
        }
    }

    pub fn to_line(&self) -> String {
        match self {
            Entry::Exact(d) => format!("0.0.0.0 {d}"),
            Entry::Wildcard(d) => format!("||{d}^"),
        }
    }

    pub fn domain(&self) -> &str {
        match self {
            Entry::Exact(d) | Entry::Wildcard(d) => d,
        }
    }
}

fn is_wildcard_key(key: &str) -> bool {
    key.starts_with("||") && key.ends_with('^')
}

pub fn key_domain(key: &str) -> &str {
    key.strip_prefix("||")
        .and_then(|k| k.strip_suffix('^'))
        .unwrap_or(key)
}

pub fn parent_domains(domain: &str) -> impl Iterator<Item = &str> {
    domain
        .match_indices('.')
        .map(move |(i, _)| &domain[i + 1..])
}

pub fn wildcard_domains(keys: &HashSet<String>, all_wildcard: bool) -> HashSet<&str> {
    keys.iter()
        .filter(|k| all_wildcard || is_wildcard_key(k))
        .map(|k| key_domain(k))
        .collect()
}

pub fn collapse_entries(
    keys: &HashSet<String>,
    candidates: &HashSet<&str>,
    is_demoted: impl Fn(&str) -> bool,
) -> Vec<Entry> {
    let wildcards: HashSet<&str> = candidates
        .iter()
        .copied()
        .filter(|d| !is_demoted(d))
        .collect();
    let covered = |domain: &str| parent_domains(domain).any(|p| wildcards.contains(p));

    let mut entries: Vec<Entry> = candidates
        .iter()
        .filter(|d| !covered(d))
        .map(|d| {
            if wildcards.contains(d) {
                Entry::Wildcard(d.to_string())
            } else {
                Entry::Exact(d.to_string())
            }
        })
        .collect();
    entries.extend(
        keys.iter()
            .map(|k| key_domain(k))
            .filter(|d| !candidates.contains(d) && !covered(d))
            .map(|d| Entry::Exact(d.to_string())),
    );
    entries
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Ignored,
    Block { entry: Entry, important: bool },
    Exception { domain: String, important: bool },
    BadFilter(String),
    ModifierRule,
    IpLiteral,
}

struct Rule<'a> {
    exception: bool,
    pattern: &'a str,
    modifiers: Vec<&'a str>,
}

impl Rule<'_> {
    fn has(&self, name: &str) -> bool {
        self.modifiers.iter().any(|m| is_modifier(m, name))
    }

    fn only_important(&self) -> bool {
        self.modifiers.iter().all(|m| is_modifier(m, "important"))
    }

    fn text_without_badfilter(&self) -> String {
        let mut modifiers: Vec<String> = self
            .modifiers
            .iter()
            .filter(|m| !is_modifier(m, "badfilter"))
            .map(|m| m.to_lowercase())
            .collect();
        modifiers.sort_unstable();

        let mut text = String::new();
        if self.exception {
            text.push_str("@@");
        }
        text.push_str(&self.pattern.to_lowercase());
        if !modifiers.is_empty() {
            text.push('$');
            text.push_str(&modifiers.join(","));
        }
        text
    }
}

fn is_modifier(modifier: &str, name: &str) -> bool {
    modifier.eq_ignore_ascii_case(name)
}

fn strip_comment(line: &str) -> &str {
    line.find(['#', '!']).map_or(line, |i| &line[..i]).trim()
}

fn split_rule(line: &str) -> Option<Rule<'_>> {
    let (exception, rest) = match line.strip_prefix("@@") {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    if rest.starts_with('/') {
        return None;
    }
    let (pattern, modifiers) = rest.split_once('$').unwrap_or((rest, ""));
    Some(Rule {
        exception,
        pattern,
        modifiers: modifiers
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .collect(),
    })
}

fn anchored_domain(pattern: &str) -> Option<&str> {
    pattern.strip_prefix("||")?.strip_suffix('^')
}

fn valid_domain(domain: &str) -> Option<String> {
    let d = normalize_domain(domain);
    (!d.contains('*') && validate_domain(&d)).then_some(d)
}

fn is_ip_literal(domain: &str) -> bool {
    domain.parse::<Ipv4Addr>().is_ok()
}

fn block(domain: &str, wildcard: bool, important: bool) -> Parsed {
    if is_ip_literal(&normalize_domain(domain)) {
        return Parsed::IpLiteral;
    }
    match valid_domain(domain) {
        None => Parsed::Ignored,
        Some(d) => Parsed::Block {
            entry: if wildcard {
                Entry::Wildcard(d)
            } else {
                Entry::Exact(d)
            },
            important,
        },
    }
}

fn parse_exception(rule: &Rule) -> Parsed {
    let pattern = rule.pattern.strip_suffix('|').unwrap_or(rule.pattern);
    match anchored_domain(pattern).and_then(valid_domain) {
        Some(domain) if rule.only_important() => Parsed::Exception {
            domain,
            important: rule.has("important"),
        },
        _ => Parsed::Ignored,
    }
}

pub fn parse_line(line: &str, allow_wildcards: bool) -> Parsed {
    let line = strip_comment(line);
    if line.is_empty() {
        return Parsed::Ignored;
    }

    if let Some(caps) = IP_DOMAIN_RE.captures(line) {
        return caps
            .get(1)
            .map_or(Parsed::Ignored, |host| block(host.as_str(), false, false));
    }

    let Some(rule) = split_rule(line) else {
        return Parsed::Ignored;
    };

    if rule.has("badfilter") {
        return Parsed::BadFilter(rule.text_without_badfilter());
    }
    if rule.exception {
        return parse_exception(&rule);
    }

    if let Some(domain) = anchored_domain(rule.pattern) {
        return match block(domain, allow_wildcards, rule.has("important")) {
            Parsed::Block { .. } if !rule.only_important() => Parsed::ModifierRule,
            parsed => parsed,
        };
    }
    if line.contains('$') {
        return Parsed::Ignored;
    }

    if let Some(stripped) = line.strip_prefix("*.") {
        return block(stripped, allow_wildcards, false);
    }

    if !line.contains(' ') && !line.contains('/') && !line.contains('?') {
        return block(line, false, false);
    }

    Parsed::Ignored
}

pub fn rule_text(line: &str) -> Option<String> {
    let line = strip_comment(line);
    if line.is_empty() || IP_DOMAIN_RE.is_match(line) {
        return None;
    }
    split_rule(line).map(|rule| rule.text_without_badfilter())
}

pub fn format_num(n: usize) -> String {
    let s = n.to_string();
    let mut result = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            result.push(',');
        }
        result.push(c);
    }
    result.chars().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_domain() {
        assert!(validate_domain("example.com"));
        assert!(validate_domain("sub.example.com"));
        assert!(validate_domain("a.b.c.d.example.com"));
        assert!(!validate_domain("localhost"));
        assert!(!validate_domain("test.local"));
        assert!(!validate_domain(""));
        assert!(!validate_domain("-invalid.com"));
    }

    #[test]
    fn test_normalize_domain() {
        assert_eq!(normalize_domain("Example.COM"), "example.com");
        assert_eq!(normalize_domain("test.com."), "test.com");
    }

    fn exact(domain: &str) -> Parsed {
        Parsed::Block {
            entry: Entry::Exact(domain.to_string()),
            important: false,
        }
    }

    fn wildcard(domain: &str) -> Parsed {
        Parsed::Block {
            entry: Entry::Wildcard(domain.to_string()),
            important: false,
        }
    }

    #[test]
    fn test_parse_line_hosts_and_plain() {
        assert_eq!(
            parse_line("0.0.0.0 ads.example.com", true),
            exact("ads.example.com")
        );
        assert_eq!(
            parse_line("ads.example.com", false),
            exact("ads.example.com")
        );
    }

    #[test]
    fn test_parse_line_abp_respects_flag() {
        assert_eq!(parse_line("||foo.com^", true), wildcard("foo.com"));
        assert_eq!(parse_line("||foo.com^", false), exact("foo.com"));
        assert_eq!(parse_line("||Foo.COM^", true), wildcard("foo.com"));
    }

    #[test]
    fn test_parse_line_star_sugar_respects_flag() {
        assert_eq!(parse_line("*.bar.com", true), wildcard("bar.com"));
        assert_eq!(parse_line("*.bar.com", false), exact("bar.com"));
    }

    #[test]
    fn test_parse_line_rejects_junk() {
        assert_eq!(parse_line("# comment", true), Parsed::Ignored);
        assert_eq!(parse_line("! comment", true), Parsed::Ignored);
        assert_eq!(parse_line("", true), Parsed::Ignored);
        assert_eq!(parse_line("||*.^", true), Parsed::Ignored);
        assert_eq!(parse_line("*.", true), Parsed::Ignored);
        assert_eq!(parse_line("||foo.com", true), Parsed::Ignored);
        assert_eq!(parse_line("||foo.com/path^", true), Parsed::Ignored);
        assert_eq!(parse_line("/^ads[0-9]+\\.com$/", true), Parsed::Ignored);
    }

    #[test]
    fn test_parse_line_inline_comment() {
        assert_eq!(
            parse_line("ads.example.com # inline comment", true),
            exact("ads.example.com")
        );
    }

    #[test]
    fn test_parse_line_important_keeps_the_block() {
        for allow_wildcards in [true, false] {
            let expected = if allow_wildcards {
                Entry::Wildcard("pixel.example.com".to_string())
            } else {
                Entry::Exact("pixel.example.com".to_string())
            };
            assert_eq!(
                parse_line("||pixel.example.com^$important", allow_wildcards),
                Parsed::Block {
                    entry: expected,
                    important: true,
                }
            );
        }
        assert_eq!(parse_line("||foo.com^$", true), wildcard("foo.com"));
    }

    #[test]
    fn test_parse_line_badfilter_is_never_a_block() {
        for allow_wildcards in [true, false] {
            assert_eq!(
                parse_line("||pl.ua^$badfilter", allow_wildcards),
                Parsed::BadFilter("||pl.ua^".to_string())
            );
        }
        assert_eq!(
            parse_line("example.org$badfilter", false),
            Parsed::BadFilter("example.org".to_string())
        );
        assert_eq!(
            parse_line("||Example.org^$badfilter,important", false),
            Parsed::BadFilter("||example.org^$important".to_string())
        );
        assert_eq!(
            parse_line("@@||example.org^$badfilter", true),
            Parsed::BadFilter("@@||example.org^".to_string())
        );
    }

    #[test]
    fn test_parse_line_skips_rules_with_other_modifiers() {
        let rules = [
            "||example.org^$dnsrewrite=1.2.3.4",
            "||example.org^$dnsrewrite=NOERROR;A;1.2.3.4",
            "||example.org^$denyallow=sub.example.org",
            "||example.org^$client=127.0.0.1",
            "||example.org^$client=~Mom|~Dad|Kids",
            "||example.org^$dnstype=AAAA",
            "||example.org^$ctag=device_pc|device_phone",
            "||example.org^$respgeo=US",
            "||example.org^$client=127.0.0.1,dnstype=A",
            "||example.org^$important,dnstype=A",
            "||example.org^$third-party",
            "||example.org^$all",
        ];
        for rule in rules {
            for allow_wildcards in [true, false] {
                assert_eq!(
                    parse_line(rule, allow_wildcards),
                    Parsed::ModifierRule,
                    "{rule}"
                );
            }
        }
        assert_eq!(parse_line("example.org$important", false), Parsed::Ignored);
        assert_eq!(
            parse_line("||example.org/ads^$dnstype=A", true),
            Parsed::Ignored
        );
    }

    #[test]
    fn test_parse_line_exceptions() {
        assert_eq!(
            parse_line("@@||cdn.example.com^", true),
            Parsed::Exception {
                domain: "cdn.example.com".to_string(),
                important: false,
            }
        );
        assert_eq!(
            parse_line("@@||cdn.example.com^|", true),
            Parsed::Exception {
                domain: "cdn.example.com".to_string(),
                important: false,
            }
        );
        assert_eq!(
            parse_line("@@||cdn.example.com^$important", true),
            Parsed::Exception {
                domain: "cdn.example.com".to_string(),
                important: true,
            }
        );
        assert_eq!(
            parse_line("@@||cdn.example.com^$dnsrewrite", true),
            Parsed::Ignored
        );
        assert_eq!(parse_line("@@|cdn.example.com^|", true), Parsed::Ignored);
        assert_eq!(parse_line("@@/example.*/", true), Parsed::Ignored);
    }

    #[test]
    fn test_parse_line_drops_ip_literals() {
        assert_eq!(parse_line("0.0.0.0 1.2.3.4", false), Parsed::IpLiteral);
        assert_eq!(parse_line("0.0.0.0 0.0.0.0", false), Parsed::IpLiteral);
        assert_eq!(parse_line("93.184.216.34", false), Parsed::IpLiteral);
        assert_eq!(parse_line("||93.184.216.34^", true), Parsed::IpLiteral);
        assert_eq!(parse_line("*.93.184.216.34", true), Parsed::IpLiteral);
        assert_eq!(
            parse_line("4.3.2.1.in-addr.arpa", false),
            exact("4.3.2.1.in-addr.arpa")
        );
        assert_eq!(parse_line("1.2.3.example", false), exact("1.2.3.example"));
    }

    #[test]
    fn test_rule_text_normalises_case_and_modifier_order() {
        assert_eq!(rule_text("||Pl.UA^"), Some("||pl.ua^".to_string()));
        assert_eq!(
            rule_text("||a.com^$dnstype=A,client=x"),
            Some("||a.com^$client=x,dnstype=a".to_string())
        );
        assert_eq!(rule_text("@@||a.com^"), Some("@@||a.com^".to_string()));
        assert_eq!(rule_text("a.com"), Some("a.com".to_string()));
        assert_eq!(rule_text("0.0.0.0 a.com"), None);
        assert_eq!(rule_text("# a.com"), None);
    }

    #[test]
    fn test_entry_into_key() {
        assert_eq!(Entry::Exact("foo.com".to_string()).into_key(), "foo.com");
        assert_eq!(
            Entry::Wildcard("foo.com".to_string()).into_key(),
            "||foo.com^"
        );
    }

    #[test]
    fn test_entry_from_key_and_to_line() {
        assert_eq!(
            Entry::from_key("foo.com"),
            Entry::Exact("foo.com".to_string())
        );
        assert_eq!(
            Entry::from_key("||foo.com^"),
            Entry::Wildcard("foo.com".to_string())
        );
        assert_eq!(Entry::from_key("foo.com").to_line(), "0.0.0.0 foo.com");
        assert_eq!(Entry::from_key("||foo.com^").to_line(), "||foo.com^");
    }

    #[test]
    fn test_key_domain() {
        assert_eq!(key_domain("foo.com"), "foo.com");
        assert_eq!(key_domain("||foo.com^"), "foo.com");
    }

    fn keys(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn sorted_lines(entries: Vec<Entry>) -> Vec<String> {
        let mut lines: Vec<String> = entries.iter().map(Entry::to_line).collect();
        lines.sort();
        lines
    }

    fn collapse(items: &[&str], all_wildcard: bool, demoted: &[&str]) -> Vec<String> {
        let keys = keys(items);
        let candidates = wildcard_domains(&keys, all_wildcard);
        sorted_lines(collapse_entries(&keys, &candidates, |d| {
            demoted.contains(&d)
        }))
    }

    #[test]
    fn test_collapse_abp_output_has_no_duplicates() {
        assert_eq!(
            collapse(&["foo.com", "||foo.com^"], true, &[]),
            vec!["||foo.com^"]
        );
    }

    #[test]
    fn test_collapse_abp_output_drops_covered_subdomains() {
        assert_eq!(
            collapse(
                &[
                    "example.com",
                    "ads.example.com",
                    "a.b.example.com",
                    "other.com",
                ],
                true,
                &[],
            ),
            vec!["||example.com^", "||other.com^"]
        );
    }

    #[test]
    fn test_collapse_drops_exact_entries_covered_by_wildcards() {
        assert_eq!(
            collapse(
                &[
                    "||example.com^",
                    "example.com",
                    "ads.example.com",
                    "||cdn.example.com^",
                    "other.com",
                ],
                false,
                &[],
            ),
            vec!["0.0.0.0 other.com", "||example.com^"]
        );
    }

    #[test]
    fn test_collapse_keeps_exact_subdomains_without_wildcard_parent() {
        assert_eq!(
            collapse(&["example.com", "ads.example.com"], false, &[]),
            vec!["0.0.0.0 ads.example.com", "0.0.0.0 example.com"]
        );
    }

    #[test]
    fn test_collapse_does_not_match_partial_labels() {
        assert_eq!(
            collapse(&["||example.com^", "badexample.com"], false, &[]),
            vec!["0.0.0.0 badexample.com", "||example.com^"]
        );
    }

    #[test]
    fn test_collapse_demoted_wildcard_becomes_exact_and_uncovers_subdomains() {
        assert_eq!(
            collapse(
                &[
                    "||example.com^",
                    "ads.example.com",
                    "a.ads.example.com",
                    "||other.com^",
                    "x.other.com",
                ],
                false,
                &["example.com"],
            ),
            vec![
                "0.0.0.0 a.ads.example.com",
                "0.0.0.0 ads.example.com",
                "0.0.0.0 example.com",
                "||other.com^",
            ]
        );
    }

    #[test]
    fn test_collapse_demoted_wildcard_is_not_duplicated_by_its_exact_key() {
        assert_eq!(
            collapse(&["||example.com^", "example.com"], false, &["example.com"]),
            vec!["0.0.0.0 example.com"]
        );
    }

    #[test]
    fn test_collapse_keeps_nested_wildcards_under_a_demoted_one() {
        assert_eq!(
            collapse(
                &[
                    "||example.com^",
                    "||ads.example.com^",
                    "x.ads.example.com",
                    "||a.cdn.example.com^",
                ],
                false,
                &["example.com"],
            ),
            vec![
                "0.0.0.0 example.com",
                "||a.cdn.example.com^",
                "||ads.example.com^",
            ]
        );
    }

    #[test]
    fn test_collapse_demoted_wildcard_under_a_kept_wildcard_stays_covered() {
        assert_eq!(
            collapse(
                &["||example.com^", "||ads.example.com^", "x.ads.example.com"],
                false,
                &["ads.example.com"],
            ),
            vec!["||example.com^"]
        );
    }

    #[test]
    fn test_collapse_abp_output_demotes_to_exact_lines() {
        assert_eq!(
            collapse(
                &["example.com", "ads.example.com", "x.ads.example.com"],
                true,
                &["example.com"],
            ),
            vec!["0.0.0.0 example.com", "||ads.example.com^"]
        );
    }

    #[test]
    fn test_format_num() {
        assert_eq!(format_num(0), "0");
        assert_eq!(format_num(999), "999");
        assert_eq!(format_num(1000), "1,000");
        assert_eq!(format_num(1622550), "1,622,550");
    }
}

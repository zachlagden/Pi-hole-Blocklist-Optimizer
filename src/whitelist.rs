use anyhow::Result;
use log::{debug, info, warn};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Once;

use crate::domain::{key_domain, normalize_domain, parent_domains, validate_domain};
use crate::probe::SuffixProbe;

enum Reach {
    Bounded(Box<SuffixProbe>),
    AnyDomain,
    Unknown(String),
}

struct Pattern {
    source: String,
    regex: Regex,
    reach: Reach,
}

impl Pattern {
    fn new(source: &str, regex: Regex) -> Self {
        let reach = match SuffixProbe::new(regex.as_str()) {
            Ok(probe) if probe.allows_host_under_any_domain() => Reach::AnyDomain,
            Ok(probe) => Reach::Bounded(Box::new(probe)),
            Err(e) => Reach::Unknown(format!("{e:#}")),
        };
        Self {
            source: source.to_string(),
            regex,
            reach,
        }
    }
}

#[derive(Debug, Default)]
pub struct Demotions {
    entries_by_wildcard: HashMap<String, BTreeSet<String>>,
}

impl Demotions {
    fn add(&mut self, wildcard: &str, entry: &str) {
        match self.entries_by_wildcard.get_mut(wildcard) {
            Some(entries) => {
                if !entries.contains(entry) {
                    entries.insert(entry.to_string());
                }
            }
            None => {
                self.entries_by_wildcard
                    .insert(wildcard.to_string(), BTreeSet::from([entry.to_string()]));
            }
        }
    }

    pub fn contains(&self, domain: &str) -> bool {
        self.entries_by_wildcard.contains_key(domain)
    }

    pub fn len(&self) -> usize {
        self.entries_by_wildcard.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries_by_wildcard.is_empty()
    }

    pub fn wildcards_by_entry(&self) -> BTreeMap<&str, Vec<&str>> {
        let mut by_entry: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (wildcard, entries) in &self.entries_by_wildcard {
            for entry in entries {
                by_entry.entry(entry).or_default().push(wildcard);
            }
        }
        for wildcards in by_entry.values_mut() {
            wildcards.sort_unstable();
        }
        by_entry
    }
}

pub struct WhitelistManager {
    exact_domains: HashSet<String>,
    patterns: Vec<Pattern>,
    combined_pattern: Option<Regex>,
    enable_subdomain: bool,
    listed_only_warning: Once,
}

impl WhitelistManager {
    pub fn load(whitelist_file: &str, enable_subdomain: bool) -> Self {
        if !Path::new(whitelist_file).exists() {
            debug!("Whitelist file not found: {whitelist_file}");
            return Self::parse("", enable_subdomain);
        }

        match std::fs::read_to_string(whitelist_file) {
            Ok(content) => Self::parse(&content, enable_subdomain),
            Err(e) => {
                log::error!("Failed to load whitelist: {e}");
                Self::parse("", enable_subdomain)
            }
        }
    }

    pub fn parse(content: &str, enable_subdomain: bool) -> Self {
        let mut manager = Self {
            exact_domains: HashSet::new(),
            patterns: Vec::new(),
            combined_pattern: None,
            enable_subdomain,
            listed_only_warning: Once::new(),
        };

        let mut exact_count = 0usize;
        let mut wildcard_count = 0usize;
        let mut regex_count = 0usize;
        let mut all_patterns: Vec<String> = Vec::new();

        for (line_num, line) in content.lines().enumerate() {
            let line = if let Some(pos) = line.find('#') {
                &line[..pos]
            } else {
                line
            };
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            // Regex pattern: /pattern/
            if line.starts_with('/') && line.ends_with('/') && line.len() > 2 {
                let pattern = &line[1..line.len() - 1];
                match Regex::new(pattern) {
                    Ok(regex) => {
                        all_patterns.push(format!("(?:{pattern})"));
                        manager.patterns.push(Pattern::new(line, regex));
                        regex_count += 1;
                    }
                    Err(e) => {
                        warn!("Invalid regex on line {}: {pattern} - {e}", line_num + 1);
                    }
                }
                continue;
            }

            // Wildcard pattern: contains *
            if line.contains('*') {
                let regex_pattern = format!("^{}$", line.replace('.', r"\.").replace('*', ".*"));
                match Regex::new(&regex_pattern) {
                    Ok(regex) => {
                        all_patterns.push(format!("(?:{regex_pattern})"));
                        manager.patterns.push(Pattern::new(line, regex));
                        wildcard_count += 1;
                    }
                    Err(e) => {
                        warn!("Invalid wildcard on line {}: {line} - {e}", line_num + 1);
                    }
                }
                continue;
            }

            // Exact domain
            let domain = normalize_domain(line);
            if validate_domain(&domain) {
                manager.exact_domains.insert(domain);
                exact_count += 1;
            }
        }

        // Build combined regex for wildcard and regex patterns
        if !all_patterns.is_empty() {
            match Regex::new(&all_patterns.join("|")) {
                Ok(re) => manager.combined_pattern = Some(re),
                Err(_) => warn!("Failed to compile combined whitelist pattern"),
            }
        }

        let total = exact_count + wildcard_count + regex_count;
        if total > 0 {
            info!(
                "Loaded {total} whitelist entries: {exact_count} exact, \
                 {wildcard_count} wildcard, {regex_count} regex"
            );
        }

        manager
    }

    /// Check if domain is a subdomain of any whitelisted exact domain.
    /// Zero-allocation: iterates through dot positions and checks suffixes.
    fn check_subdomain(&self, domain: &str) -> bool {
        let mut start = 0;
        while let Some(dot_pos) = domain[start..].find('.') {
            start += dot_pos + 1;
            if self.exact_domains.contains(&domain[start..]) {
                return true;
            }
        }
        false
    }

    fn is_empty(&self) -> bool {
        self.exact_domains.is_empty() && self.combined_pattern.is_none()
    }

    pub fn allows(&self, domain: &str) -> bool {
        self.exact_domains.contains(domain)
            || (self.enable_subdomain && self.check_subdomain(domain))
            || self
                .combined_pattern
                .as_ref()
                .is_some_and(|re| re.is_match(domain))
    }

    fn matching_entry(&self, domain: &str) -> Option<&str> {
        if let Some(entry) = self.exact_domains.get(domain) {
            return Some(entry);
        }
        if self.enable_subdomain {
            let parent = parent_domains(domain).find_map(|p| self.exact_domains.get(p));
            if let Some(entry) = parent {
                return Some(entry);
            }
        }
        self.patterns
            .iter()
            .find(|p| p.regex.is_match(domain))
            .map(|p| p.source.as_str())
    }

    pub fn filter_domains(&self, domains: &HashSet<String>) -> (HashSet<String>, HashSet<String>) {
        if self.is_empty() {
            return (domains.clone(), HashSet::new());
        }

        let mut filtered = HashSet::with_capacity(domains.len());
        let mut removed = HashSet::new();

        for key in domains {
            if self.allows(key_domain(key)) {
                removed.insert(key.clone());
            } else {
                filtered.insert(key.clone());
            }
        }

        if !removed.is_empty() {
            info!("Filtered {} whitelisted domains", removed.len());
        }

        (filtered, removed)
    }

    pub fn demotions(&self, wildcards: &HashSet<&str>, allowed_hosts: &HashSet<&str>) -> Demotions {
        let mut demotions = Demotions::default();
        if wildcards.is_empty() || self.is_empty() {
            return demotions;
        }
        self.listed_only_warning
            .call_once(|| self.warn_about_listed_only_patterns());

        for entry in &self.exact_domains {
            for parent in parent_domains(entry).filter(|p| wildcards.contains(p)) {
                demotions.add(parent, entry);
            }
        }

        for host in allowed_hosts {
            let mut parents = parent_domains(host)
                .filter(|p| wildcards.contains(p))
                .peekable();
            if parents.peek().is_none() {
                continue;
            }
            let entry = self.matching_entry(host).unwrap_or(host);
            for parent in parents {
                demotions.add(parent, entry);
            }
        }

        let probes: Vec<(&str, &SuffixProbe)> = self
            .patterns
            .iter()
            .filter_map(|p| match &p.reach {
                Reach::Bounded(probe) => Some((p.source.as_str(), probe.as_ref())),
                Reach::AnyDomain | Reach::Unknown(_) => None,
            })
            .collect();
        for wildcard in wildcards {
            for (source, probe) in &probes {
                if probe.allows_host_under(wildcard) {
                    demotions.add(wildcard, source);
                }
            }
        }

        demotions
    }

    fn warn_about_listed_only_patterns(&self) {
        for pattern in &self.patterns {
            let reason = match &pattern.reach {
                Reach::Bounded(_) => continue,
                Reach::AnyDomain => "can match a hostname under any domain".to_string(),
                Reach::Unknown(e) => format!("could not be analysed ({e})"),
            };
            warn!(
                "Whitelist pattern {} {reason}, so under a wildcard it protects only \
                 the hostnames that a feed lists",
                pattern.source
            );
        }
    }

    pub fn generate_report(
        &self,
        output_file: &str,
        removed_domains: &HashSet<String>,
        demotions: &[(String, Demotions)],
    ) -> Result<()> {
        use std::io::Write;

        let file = std::fs::File::create(output_file)?;
        let mut w = std::io::BufWriter::new(file);

        writeln!(w, "Whitelist Report")?;
        writeln!(w, "{}", "=".repeat(80))?;
        writeln!(w)?;
        writeln!(
            w,
            "Generated: {}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
        )?;
        writeln!(w)?;
        writeln!(w, "Total Domains Removed: {}", removed_domains.len())?;
        writeln!(w)?;

        // Categorize removed domains by match type
        let mut exact = Vec::new();
        let mut subdomain = Vec::new();
        let mut pattern = Vec::new();

        for key in removed_domains {
            let domain = key_domain(key);
            if self.exact_domains.contains(domain) {
                exact.push(key.as_str());
            } else if self.enable_subdomain && self.check_subdomain(domain) {
                subdomain.push(key.as_str());
            } else {
                pattern.push(key.as_str());
            }
        }

        exact.sort();
        subdomain.sort();
        pattern.sort();

        if !exact.is_empty() {
            writeln!(w, "Exact Matches: {}", exact.len())?;
            for d in exact.iter().take(100) {
                writeln!(w, "  - {d}")?;
            }
            if exact.len() > 100 {
                writeln!(w, "  ... and {} more", exact.len() - 100)?;
            }
            writeln!(w)?;
        }

        if !subdomain.is_empty() {
            writeln!(w, "Subdomain Matches: {}", subdomain.len())?;
            for d in subdomain.iter().take(100) {
                writeln!(w, "  - {d}")?;
            }
            if subdomain.len() > 100 {
                writeln!(w, "  ... and {} more", subdomain.len() - 100)?;
            }
            writeln!(w)?;
        }

        if !pattern.is_empty() {
            writeln!(w, "Pattern Matches (wildcard/regex): {}", pattern.len())?;
            for d in pattern.iter().take(100) {
                writeln!(w, "  - {d}")?;
            }
            if pattern.len() > 100 {
                writeln!(w, "  ... and {} more", pattern.len() - 100)?;
            }
            writeln!(w)?;
        }

        for (label, demoted) in demotions.iter().filter(|(_, d)| !d.is_empty()) {
            writeln!(w, "Wildcards Demoted ({label}): {}", demoted.len())?;
            for (entry, wildcards) in demoted.wildcards_by_entry() {
                writeln!(w, "  {entry}: {}", wildcards.len())?;
                for d in wildcards.iter().take(100) {
                    writeln!(w, "    - ||{d}^")?;
                }
                if wildcards.len() > 100 {
                    writeln!(w, "    ... and {} more", wildcards.len() - 100)?;
                }
            }
            writeln!(w)?;
        }

        info!("Whitelist report saved to: {output_file}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager(content: &str, enable_subdomain: bool) -> WhitelistManager {
        WhitelistManager::parse(content, enable_subdomain)
    }

    fn keys(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn demoted(wl: &WhitelistManager, wildcards: &[&str], allowed_hosts: &[&str]) -> Vec<String> {
        let wildcards: HashSet<&str> = wildcards.iter().copied().collect();
        let allowed_hosts: HashSet<&str> = allowed_hosts.iter().copied().collect();
        let demotions = wl.demotions(&wildcards, &allowed_hosts);
        let mut lines: Vec<String> = demotions
            .wildcards_by_entry()
            .iter()
            .flat_map(|(entry, wildcards)| wildcards.iter().map(move |w| format!("{w} <- {entry}")))
            .collect();
        lines.sort();
        lines
    }

    #[test]
    fn exact_entries_match_abp_rules() {
        let wl = manager("example.com", true);
        let (filtered, removed) = wl.filter_domains(&keys(&[
            "||example.com^",
            "||ads.example.com^",
            "||other.com^",
        ]));
        assert_eq!(removed, keys(&["||example.com^", "||ads.example.com^"]));
        assert_eq!(filtered, keys(&["||other.com^"]));
    }

    #[test]
    fn patterns_match_abp_rules_by_domain() {
        let wl = manager("/^ads\\..*$/", true);
        let (filtered, removed) = wl.filter_domains(&keys(&["||ads.example.com^", "foo.com"]));
        assert_eq!(removed, keys(&["||ads.example.com^"]));
        assert_eq!(filtered, keys(&["foo.com"]));
    }

    #[test]
    fn subdomain_matching_can_be_disabled_for_abp_rules() {
        let wl = manager("example.com", false);
        let (filtered, removed) =
            wl.filter_domains(&keys(&["||example.com^", "||ads.example.com^"]));
        assert_eq!(removed, keys(&["||example.com^"]));
        assert_eq!(filtered, keys(&["||ads.example.com^"]));
    }

    #[test]
    fn bare_entry_demotes_every_wildcard_above_it() {
        let wl = manager("cws.conviva.com\nzee.cws.conviva.com", true);
        assert_eq!(
            demoted(&wl, &["conviva.com", "other.com", "nviva.com"], &[]),
            vec![
                "conviva.com <- cws.conviva.com",
                "conviva.com <- zee.cws.conviva.com",
            ]
        );
    }

    #[test]
    fn bare_entry_demotes_wildcards_at_every_level_above_it() {
        let wl = manager("rest.iad-03.braze.com", true);
        assert_eq!(
            demoted(&wl, &["braze.com", "iad-03.braze.com"], &[]),
            vec![
                "braze.com <- rest.iad-03.braze.com",
                "iad-03.braze.com <- rest.iad-03.braze.com",
            ]
        );
    }

    #[test]
    fn bare_entry_demotes_parents_with_subdomain_matching_disabled() {
        let wl = manager("cws.conviva.com", false);
        assert_eq!(
            demoted(&wl, &["conviva.com"], &[]),
            vec!["conviva.com <- cws.conviva.com"]
        );
    }

    #[test]
    fn unrelated_and_lower_wildcards_are_untouched() {
        let wl = manager(
            "cws.conviva.com\n*.skype.com\n/^cdn\\.example\\.com$/",
            true,
        );
        assert!(demoted(
            &wl,
            &[
                "other.com",
                "ads.conviva.com",
                "skype.net",
                "ads.example.com",
                "a.cdn.example.org",
            ],
            &[],
        )
        .is_empty());
    }

    #[test]
    fn star_entry_demotes_the_wildcard_on_its_own_domain_and_above() {
        let wl = manager("*.cdn.example.com", true);
        assert_eq!(
            demoted(&wl, &["cdn.example.com", "example.com", "other.com"], &[]),
            vec![
                "cdn.example.com <- *.cdn.example.com",
                "example.com <- *.cdn.example.com",
            ]
        );
    }

    #[test]
    fn anchored_literal_regex_demotes_wildcards_above_its_host() {
        let wl = manager("/^cdn\\.example\\.com$/", true);
        assert_eq!(
            demoted(&wl, &["example.com", "ads.example.com", "other.com"], &[]),
            vec!["example.com <- /^cdn\\.example\\.com$/"]
        );
    }

    #[test]
    fn shaped_regex_demotes_wildcards_it_can_match_under_without_a_listed_host() {
        let wl = manager("/^v[0-9]+\\.events\\.data\\.microsoft\\.com$/", true);
        assert_eq!(
            demoted(
                &wl,
                &[
                    "events.data.microsoft.com",
                    "microsoft.com",
                    "settings.data.microsoft.com",
                ],
                &[],
            ),
            vec![
                "events.data.microsoft.com <- /^v[0-9]+\\.events\\.data\\.microsoft\\.com$/",
                "microsoft.com <- /^v[0-9]+\\.events\\.data\\.microsoft\\.com$/",
            ]
        );
    }

    #[test]
    fn open_ended_pattern_demotes_only_above_listed_hosts() {
        for pattern in ["/[a-z]\\.thumbs\\.redditmedia\\.com/", "ads.*", "*thumbs*"] {
            let wl = manager(pattern, true);
            assert!(
                demoted(&wl, &["redditmedia.com", "example.com"], &[]).is_empty(),
                "{pattern}"
            );
        }

        let wl = manager("/[a-z]\\.thumbs\\.redditmedia\\.com/", true);
        assert_eq!(
            demoted(
                &wl,
                &["redditmedia.com", "example.com"],
                &["a.thumbs.redditmedia.com"],
            ),
            vec!["redditmedia.com <- /[a-z]\\.thumbs\\.redditmedia\\.com/"]
        );
    }

    #[test]
    fn listed_host_names_the_entry_that_allows_it() {
        let wl = manager("example.com\n*.cdn.example.net", true);
        assert_eq!(wl.matching_entry("a.b.example.com"), Some("example.com"));
        assert_eq!(
            wl.matching_entry("x.cdn.example.net"),
            Some("*.cdn.example.net")
        );
        assert_eq!(wl.matching_entry("example.org"), None);
    }

    #[test]
    fn empty_whitelist_demotes_nothing() {
        let wl = manager("", true);
        assert!(demoted(&wl, &["example.com"], &["a.example.com"]).is_empty());
    }
}

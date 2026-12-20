use anyhow::{Context, Result};
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};
use log::{debug, error, info, warn};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use crate::client::HttpClient;
use crate::config::{load_blocklists, AppConfig};
use crate::domain::{collapse_entries, format_num, key_domain, wildcard_domains, Entry};
use crate::feed::{parse_feed, Feed, FeedCounts};
use crate::progress::ProgressTracker;
use crate::whitelist::{Demotions, WhitelistManager};

pub struct BlocklistManager {
    pub config: AppConfig,
    http_client: HttpClient,
    progress: ProgressTracker,
    whitelist: WhitelistManager,
}

impl BlocklistManager {
    pub fn new(config: AppConfig) -> Result<Self> {
        let http_client = HttpClient::new(config.timeout)?;
        let progress = ProgressTracker::load();
        let whitelist = WhitelistManager::load(&config.whitelist_file, config.whitelist_subdomain);

        Ok(Self {
            config,
            http_client,
            progress,
            whitelist,
        })
    }

    pub async fn run(&mut self) -> Result<()> {
        let start = Instant::now();

        let blocklists = load_blocklists(&self.config.config_file, &self.progress)?;
        let categories: HashSet<String> = blocklists.iter().map(|b| b.category.clone()).collect();
        let total_lists = blocklists.len();

        if self.config.dry_run {
            info!(
                "[DRY RUN] Would process {total_lists} blocklists in {} categories",
                categories.len()
            );
            return Ok(());
        }

        self.create_directories(&categories)?;

        let mut category_domains: HashMap<String, HashSet<String>> = HashMap::new();
        let mut successful = 0usize;
        let mut skipped = 0usize;
        let mut failed = 0usize;
        let mut feed_counts = FeedCounts::default();

        if self.config.skip_download {
            info!("Skipping downloads, loading existing files...");
            for bl in &blocklists {
                let path = Path::new(&self.config.base_dir)
                    .join(&bl.category)
                    .join(format!("{}.txt", bl.name));
                if path.exists() {
                    match load_feed_from_file(&path, bl.allow_wildcards) {
                        Ok(feed) => {
                            debug!("  {}: {} domains (from file)", bl.name, feed.keys.len());
                            feed_counts += report_feed_counts(&bl.name, &feed);
                            category_domains
                                .entry(bl.category.clone())
                                .or_default()
                                .extend(feed.keys);
                            successful += 1;
                        }
                        Err(e) => {
                            warn!("  {}: Failed to load - {e}", bl.name);
                            failed += 1;
                        }
                    }
                } else {
                    warn!("  {}: No local file found", bl.name);
                    failed += 1;
                }
            }
        } else {
            info!(
                "Downloading {total_lists} blocklists with {} threads...",
                self.config.threads
            );

            let pb = if self.config.quiet || self.config.verbose {
                ProgressBar::hidden()
            } else {
                let pb = ProgressBar::new(total_lists as u64);
                pb.set_style(
                    ProgressStyle::default_bar()
                        .template(
                            "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})",
                        )
                        .unwrap()
                        .progress_chars("#>-"),
                );
                pb
            };

            let client = self.http_client.clone();
            let incremental = self.config.incremental;

            let results: Vec<_> = stream::iter(blocklists.clone())
                .map(|bl| {
                    let client = client.clone();
                    async move {
                        let result = client
                            .download(
                                &bl.url,
                                if incremental {
                                    bl.etag.as_deref()
                                } else {
                                    None
                                },
                                if incremental {
                                    bl.last_modified.as_deref()
                                } else {
                                    None
                                },
                            )
                            .await;
                        (bl, result)
                    }
                })
                .buffer_unordered(self.config.threads)
                .collect()
                .await;

            for (bl, result) in results {
                pb.inc(1);

                match result {
                    Err(e) => {
                        error!("  {}: {e}", bl.name);
                        failed += 1;
                    }
                    Ok(dl) if !dl.was_modified => {
                        debug!("  {}: Not modified (skipped)", bl.name);
                        skipped += 1;

                        // Load existing local file for production list generation
                        let path = Path::new(&self.config.base_dir)
                            .join(&bl.category)
                            .join(format!("{}.txt", bl.name));
                        if path.exists() {
                            if let Ok(feed) = load_feed_from_file(&path, bl.allow_wildcards) {
                                feed_counts += report_feed_counts(&bl.name, &feed);
                                category_domains
                                    .entry(bl.category.clone())
                                    .or_default()
                                    .extend(feed.keys);
                            }
                        }
                    }
                    Ok(dl) => {
                        let content = dl.content.expect("modified response must have content");
                        let feed = process_content(&content, bl.allow_wildcards);
                        feed_counts += report_feed_counts(&bl.name, &feed);
                        let domains = feed.keys;
                        let count = domains.len();

                        if count == 0 {
                            warn!("  {}: No valid domains extracted", bl.name);
                        }

                        // Save raw file
                        let cat_dir = Path::new(&self.config.base_dir).join(&bl.category);
                        let raw_path = cat_dir.join(format!("{}.txt.raw", bl.name));
                        if let Err(e) = std::fs::write(&raw_path, &content) {
                            warn!("Failed to write raw file for {}: {e}", bl.name);
                        }

                        // Save optimized file
                        let opt_path = cat_dir.join(format!("{}.txt", bl.name));
                        let entries: Vec<Entry> =
                            domains.iter().map(|k| Entry::from_key(k)).collect();
                        if let Err(e) = write_blocklist_file(&opt_path, &entries, None) {
                            warn!("Failed to write optimized file for {}: {e}", bl.name);
                        }

                        // Update progress tracker
                        self.progress.update(
                            &bl.name,
                            dl.etag.as_deref(),
                            dl.last_modified.as_deref(),
                            count,
                        );

                        category_domains
                            .entry(bl.category.clone())
                            .or_default()
                            .extend(domains);
                        successful += 1;

                        debug!("  {}: {count} domains", bl.name);
                    }
                }
            }

            pb.finish_and_clear();
        }

        // Compute unique domain count (excluding NSFW)
        let unique_domains = {
            let mut all: HashSet<&String> = HashSet::new();
            for (cat, domains) in &category_domains {
                if cat != "nsfw" {
                    all.extend(domains);
                }
            }
            all.len()
        };

        let mut whitelisted = 0usize;
        let mut final_domains = unique_domains;
        let mut demoted_wildcards = 0usize;

        // Create production lists
        if !self.config.skip_optimize {
            let production = self.create_production_lists(&category_domains)?;
            whitelisted = production.whitelisted;
            final_domains = production.master_entries;
            demoted_wildcards = production.demoted_wildcards;
        }

        let elapsed = start.elapsed();

        // Print summary
        if !self.config.quiet {
            println!();
            println!("{}", "=".repeat(60));
            println!("{:>35}", "SUMMARY");
            println!("{}", "=".repeat(60));
            println!("Total lists:        {total_lists}");
            println!("Successful:         {successful}");
            println!("Skipped:            {skipped}");
            println!("Failed:             {failed}");
            println!("Unique domains:     {}", format_num(unique_domains));
            if feed_counts.modifier_rules > 0 {
                println!(
                    "Modifier rules:     {} skipped",
                    format_num(feed_counts.modifier_rules)
                );
            }
            if feed_counts.disabled_rules > 0 {
                println!(
                    "Disabled rules:     {} by $badfilter",
                    format_num(feed_counts.disabled_rules)
                );
            }
            if feed_counts.ip_literals > 0 {
                println!(
                    "IP literals:        {} dropped",
                    format_num(feed_counts.ip_literals)
                );
            }
            if whitelisted > 0 {
                println!("Whitelisted:        {}", format_num(whitelisted));
                println!("Final count:        {}", format_num(final_domains));
            }
            if demoted_wildcards > 0 {
                println!("Demoted wildcards:  {}", format_num(demoted_wildcards));
            }
            println!("Runtime:            {:.2} seconds", elapsed.as_secs_f64());
            println!("{}", "=".repeat(60));
            println!();
        }

        Ok(())
    }

    fn create_directories(&self, categories: &HashSet<String>) -> Result<()> {
        std::fs::create_dir_all(&self.config.base_dir)?;
        for cat in categories {
            std::fs::create_dir_all(Path::new(&self.config.base_dir).join(cat))?;
        }
        std::fs::create_dir_all(&self.config.prod_dir)?;
        Ok(())
    }

    fn create_production_lists(
        &self,
        category_domains: &HashMap<String, HashSet<String>>,
    ) -> Result<Production> {
        info!("Creating production blocklists...");
        info!("Applying whitelist filtering...");

        let mut filtered: Vec<(&String, HashSet<String>)> = Vec::new();
        let mut removed: Vec<(&String, HashSet<String>)> = Vec::new();
        for (cat, domains) in category_domains {
            let (cat_filtered, cat_removed) = self.whitelist.filter_domains(domains);
            filtered.push((cat, cat_filtered));
            removed.push((cat, cat_removed));
        }
        let allowed_hosts: HashSet<&str> = removed
            .iter()
            .flat_map(|(_, keys)| keys.iter().map(|k| key_domain(k)))
            .collect();
        let mut demotions: Vec<(String, Demotions)> = Vec::new();

        // Combine all non-NSFW domains
        let master_keys: HashSet<String> = filtered
            .iter()
            .filter(|(cat, _)| *cat != "nsfw")
            .flat_map(|(_, keys)| keys.iter().cloned())
            .collect();

        // Write master file
        let master_path = Path::new(&self.config.prod_dir).join("all_domains.txt");
        let (master_entries, master_demotions) =
            publish(&self.whitelist, &master_keys, false, &allowed_hosts);
        write_blocklist_file(&master_path, &master_entries, Some("Master"))?;
        info!(
            "Created Master blocklist: {} domains",
            format_num(master_entries.len())
        );
        let demoted_wildcards = master_demotions.len();
        demotions.push(("Master".to_string(), master_demotions));

        // Write per-category files
        for (cat, cat_filtered) in &filtered {
            if !category_domains[*cat].is_empty() {
                let cat_path = Path::new(&self.config.prod_dir).join(format!("{cat}.txt"));
                let label = capitalize(cat);
                let (cat_entries, cat_demotions) =
                    publish(&self.whitelist, cat_filtered, false, &allowed_hosts);
                write_blocklist_file(&cat_path, &cat_entries, Some(&label))?;
                info!(
                    "Created {label} blocklist: {} domains",
                    format_num(cat_entries.len())
                );
                demotions.push((label.clone(), cat_demotions));

                if self
                    .config
                    .abp_lists
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(cat))
                {
                    let abp_path = Path::new(&self.config.prod_dir).join(format!("{cat}_abp.txt"));
                    let abp_label = format!("{label} (ABP)");
                    let (abp_entries, abp_demotions) =
                        publish(&self.whitelist, cat_filtered, true, &allowed_hosts);
                    write_blocklist_file(&abp_path, &abp_entries, Some(&abp_label))?;
                    info!(
                        "Created {abp_label} blocklist: {} entries",
                        format_num(abp_entries.len())
                    );
                    demotions.push((abp_label, abp_demotions));
                }
            }
        }

        for (label, demoted) in demotions.iter().filter(|(_, d)| !d.is_empty()) {
            info!(
                "{label}: wildcards demoted to exact entries because the whitelist allows hosts \
                 under them: {}",
                format_num(demoted.len())
            );
            for (entry, wildcards) in demoted.wildcards_by_entry() {
                debug!(
                    "  {entry}: {} wildcards ({})",
                    wildcards.len(),
                    wildcards.join(", ")
                );
            }
        }

        let removed_set: HashSet<String> = removed
            .iter()
            .filter(|(cat, _)| *cat != "nsfw")
            .flat_map(|(_, keys)| keys.iter().cloned())
            .collect();

        // Whitelist report
        if self.config.whitelist_report && !removed_set.is_empty() {
            let report_path = Path::new(&self.config.prod_dir).join("whitelist_report.txt");
            self.whitelist.generate_report(
                report_path
                    .to_str()
                    .expect("report path must be valid UTF-8"),
                &removed_set,
                &demotions,
            )?;
        }

        Ok(Production {
            whitelisted: removed_set.len(),
            master_entries: master_entries.len(),
            demoted_wildcards,
        })
    }
}

fn publish(
    whitelist: &WhitelistManager,
    keys: &HashSet<String>,
    all_wildcard: bool,
    allowed_hosts: &HashSet<&str>,
) -> (Vec<Entry>, Demotions) {
    let candidates = wildcard_domains(keys, all_wildcard);
    let demotions = whitelist.demotions(&candidates, allowed_hosts);
    let entries = collapse_entries(keys, &candidates, |d| demotions.contains(d));
    (entries, demotions)
}

struct Production {
    whitelisted: usize,
    master_entries: usize,
    demoted_wildcards: usize,
}

fn report_feed_counts(name: &str, feed: &Feed) -> FeedCounts {
    if !feed.counts.is_zero() {
        info!("  {name}: {}", feed.counts.describe());
    }
    feed.counts
}

fn process_content(content: &[u8], allow_wildcards: bool) -> Feed {
    parse_feed(&String::from_utf8_lossy(content), allow_wildcards)
}

fn load_feed_from_file(path: &Path, allow_wildcards: bool) -> Result<Feed> {
    let content =
        std::fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;
    Ok(process_content(&content, allow_wildcards))
}

fn write_blocklist_file(path: &Path, entries: &[Entry], label: Option<&str>) -> Result<()> {
    let mut lines: Vec<String> = entries.iter().map(Entry::to_line).collect();
    lines.sort_unstable();

    let file = std::fs::File::create(path)
        .with_context(|| format!("Failed to create {}", path.display()))?;
    let mut w = std::io::BufWriter::new(file);

    let label = label.unwrap_or("Optimized");
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");

    writeln!(w, "# Pi-hole {label} Blocklist")?;
    writeln!(w, "# Last updated: {now}")?;
    writeln!(w, "# Total domains: {}", lines.len())?;
    writeln!(w)?;

    for line in lines {
        writeln!(w, "{line}")?;
    }

    Ok(())
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => first.to_uppercase().to_string() + chars.as_str(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_content_emits_wildcards_when_enabled() {
        let set = process_content(b"||foo.com^\n*.bar.com\n0.0.0.0 baz.com\n", true).keys;
        assert!(set.contains("||foo.com^"));
        assert!(set.contains("||bar.com^"));
        assert!(set.contains("baz.com"));
    }

    #[test]
    fn process_content_flattens_when_disabled() {
        let set = process_content(b"||foo.com^\n*.bar.com\n", false).keys;
        assert!(set.contains("foo.com"));
        assert!(set.contains("bar.com"));
        assert!(!set.iter().any(|d| d.contains('*') || d.starts_with("||")));
    }

    fn published(whitelist: &str, feeds: &[(&str, bool)], all_wildcard: bool) -> Vec<String> {
        let whitelist = WhitelistManager::parse(whitelist, true);
        let keys: HashSet<String> = feeds
            .iter()
            .flat_map(|(text, abp)| parse_feed(text, *abp).keys)
            .collect();
        let (filtered, removed) = whitelist.filter_domains(&keys);
        let allowed_hosts: HashSet<&str> = removed.iter().map(|k| key_domain(k)).collect();
        let (entries, _) = publish(&whitelist, &filtered, all_wildcard, &allowed_hosts);
        let mut lines: Vec<String> = entries.iter().map(Entry::to_line).collect();
        lines.sort();
        lines
    }

    const CONVIVA_WILDCARDS: &str = "||conviva.com^\n||ads.conviva.com^\n||other.com^\n";
    const CONVIVA_HOSTS: &str =
        "0.0.0.0 pings.conviva.com\n0.0.0.0 foo.conviva.com\n0.0.0.0 x.other.com\n";

    #[test]
    fn whitelisted_host_under_a_wildcard_demotes_it() {
        let lines = published(
            "cws.conviva.com\npings.conviva.com",
            &[(CONVIVA_WILDCARDS, true), (CONVIVA_HOSTS, false)],
            false,
        );
        assert_eq!(
            lines,
            vec![
                "0.0.0.0 conviva.com",
                "0.0.0.0 foo.conviva.com",
                "||ads.conviva.com^",
                "||other.com^",
            ]
        );
    }

    #[test]
    fn no_whitelisted_host_leaves_wildcards_alone() {
        let lines = published(
            "unrelated.example",
            &[(CONVIVA_WILDCARDS, true), (CONVIVA_HOSTS, false)],
            false,
        );
        assert_eq!(lines, vec!["||conviva.com^", "||other.com^"]);
    }

    #[test]
    fn bare_whitelist_entry_still_removes_wildcards_at_or_below_it() {
        let lines = published(
            "conviva.com",
            &[(CONVIVA_WILDCARDS, true), (CONVIVA_HOSTS, false)],
            false,
        );
        assert_eq!(lines, vec!["||other.com^"]);
    }

    #[test]
    fn flattened_feed_is_unaffected_by_a_whitelisted_subdomain() {
        let lines = published(
            "cws.conviva.com\npings.conviva.com",
            &[(CONVIVA_WILDCARDS, false), (CONVIVA_HOSTS, false)],
            false,
        );
        assert_eq!(
            lines,
            vec![
                "0.0.0.0 ads.conviva.com",
                "0.0.0.0 conviva.com",
                "0.0.0.0 foo.conviva.com",
                "0.0.0.0 other.com",
                "0.0.0.0 x.other.com",
            ]
        );
    }

    #[test]
    fn whitelist_patterns_demote_wildcards_above_hosts_they_allow() {
        let wildcards = "||fbcdn.example^\n||media.example^\n||events.example^\n||safe.example^\n";
        let hosts = "0.0.0.0 a.thumbs.media.example\n0.0.0.0 b.media.example\n";
        let whitelist = "*.fbcdn.example\n/[a-z]\\.thumbs\\.media\\.example/\n\
                         /^v[0-9]+\\.events\\.example$/";
        let lines = published(whitelist, &[(wildcards, true), (hosts, false)], false);
        assert_eq!(
            lines,
            vec![
                "0.0.0.0 b.media.example",
                "0.0.0.0 events.example",
                "0.0.0.0 fbcdn.example",
                "0.0.0.0 media.example",
                "||safe.example^",
            ]
        );
    }

    #[test]
    fn abp_variant_writes_an_exact_entry_above_a_whitelisted_host() {
        let hosts = "0.0.0.0 site.example\n0.0.0.0 ads.site.example\n0.0.0.0 x.ads.site.example\n\
                     0.0.0.0 other.example\n0.0.0.0 a.other.example\n";
        let lines = published("cdn.site.example", &[(hosts, false)], true);
        assert_eq!(
            lines,
            vec![
                "0.0.0.0 site.example",
                "||ads.site.example^",
                "||other.example^",
            ]
        );
    }

    #[test]
    fn write_blocklist_file_counts_written_lines() {
        let dir =
            std::env::temp_dir().join(format!("pihole-optimizer-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.txt");
        let keys: HashSet<String> = ["foo.com", "||foo.com^", "ads.foo.com", "bar.com"]
            .iter()
            .map(|s| s.to_string())
            .collect();

        let candidates = wildcard_domains(&keys, true);
        let entries = collapse_entries(&keys, &candidates, |_| false);
        write_blocklist_file(&path, &entries, None).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let body: Vec<&str> = content
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        assert_eq!(body, vec!["||bar.com^", "||foo.com^"]);
        assert!(content.contains("# Total domains: 2"));
    }
}

# Pi-hole Blocklist Optimizer

<div align="center">

![GitHub release (latest by date)](https://img.shields.io/github/v/release/zachlagden/Pi-hole-Blocklist-Optimizer?style=flat-square)
![GitHub](https://img.shields.io/github/license/zachlagden/Pi-hole-Blocklist-Optimizer?style=flat-square)
![Rust](https://img.shields.io/badge/rust-stable-orange?style=flat-square)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey?style=flat-square)
![Stars](https://img.shields.io/github/stars/zachlagden/Pi-hole-Blocklist-Optimizer?style=flat-square)

**A fast, single-binary tool for downloading, optimizing, and organizing
blocklists for [Pi-hole](https://pi-hole.net/)**

[Features](#features) • [Installation](#installation) •
[Quick Start](#quick-start) • [Whitelist](#whitelist-support) •
[Configuration](#configuration) • [Usage](#usage)

</div>

## What Does This Tool Do?

1. **Downloads** blocklists from multiple sources (async concurrent)
2. **Validates** domains and removes invalid entries
3. **Optimizes** by removing duplicates across all lists
4. **Filters** domains using your whitelist (exact, wildcard, regex)
5. **Organizes** into categories (advertising, tracking, malicious, etc.)
6. **Combines** into production-ready lists

## Features

- **Async concurrent downloads** — configurable 1-16 concurrent connections
- **Whitelist support** — filter domains with exact matches, wildcards, or regex
  patterns
- **Incremental updates** — only re-download changed lists (ETag/Last-Modified
  support)
- **Multi-format support** — handles hosts files, AdBlock, and plain domain
  formats
- **Progress tracking** — resume interrupted downloads
- **Detailed reporting** — statistics and whitelist match reports
- **Error recovery** — automatic retry with exponential backoff
- **Single binary** — no runtime dependencies, statically linked TLS

## Installation

### From GitHub Releases (Recommended)

Download the latest binary for your platform from
[Releases](https://github.com/zachlagden/Pi-hole-Blocklist-Optimizer/releases):

```bash
# Linux x86_64
curl -LO https://github.com/zachlagden/Pi-hole-Blocklist-Optimizer/releases/latest/download/pihole-optimizer-linux-x86_64
chmod +x pihole-optimizer-linux-x86_64
sudo mv pihole-optimizer-linux-x86_64 /usr/local/bin/pihole-optimizer

# Linux ARM (Raspberry Pi)
curl -LO https://github.com/zachlagden/Pi-hole-Blocklist-Optimizer/releases/latest/download/pihole-optimizer-linux-aarch64
chmod +x pihole-optimizer-linux-aarch64
sudo mv pihole-optimizer-linux-aarch64 /usr/local/bin/pihole-optimizer
```

### From Source

Requires [Rust](https://rustup.rs/) (stable).

```bash
git clone https://github.com/zachlagden/Pi-hole-Blocklist-Optimizer
cd Pi-hole-Blocklist-Optimizer
cargo build --release
# Binary at target/release/pihole-optimizer
```

## Quick Start

```bash
pihole-optimizer
```

That's it! The tool will:

1. Download blocklists from `blocklists.conf`
2. Validate and optimize domains
3. Apply whitelist filtering
4. Create production lists in `pihole_blocklists_prod/`

## Whitelist Support

Create a `whitelist.txt` file to exclude domains from the final output. Three
matching types are supported:

### Exact Domains

```
example.com           # Matches example.com and *.example.com (subdomains)
google.com
```

### Wildcard Patterns

```
*.tracking.com        # Matches any.tracking.com
ads.*                 # Matches ads.example.com, ads.site.net
*analytics*           # Matches myanalytics.com, analytics.site.net
```

### Regex Patterns

```
/^track.*\.com$/      # Matches tracker.com, tracking.com
/.*\.ads\..*$/        # Matches sub.ads.example.com
```

### Example whitelist.txt

```
# Exact domains (with subdomain matching)
github.com
googleapis.com

# Wildcards
*.cdn.example.com
*cloudfront*

# Regex patterns
/^api\..*\.com$/
```

Run with `--whitelist-report` to see which domains were filtered and by which
patterns.

Whitelist entries match ABP rules by their domain, so `example.com` removes
`||example.com^` and, with subdomain matching, `||ads.example.com^`.

### Whitelist and wildcards

Pi-hole's gravity has no exception syntax, so a published `||example.com^`
blocks every host under `example.com`, including one you whitelisted. The
optimizer never publishes an entry that covers a host the whitelist allows. When
the whitelist allows a host under a wildcard without matching the wildcard's own
domain, the wildcard is demoted to an exact entry:

```
Feeds        ||example.com^          (from an abp source)
             0.0.0.0 ads.example.com
             0.0.0.0 cdn.example.com
Whitelist    cdn.example.com
Output       0.0.0.0 example.com
             0.0.0.0 ads.example.com
```

`example.com` stays blocked, and so does every hostname under it that a feed
lists and the whitelist does not allow. Subdomains that no feed lists are no
longer blocked, because the only entry that could block them would also block
the whitelisted host. A wildcard lower down, such as `||ads.example.com^`, is
kept as long as no whitelisted host is under it.

The run logs how many wildcards it demoted. `--whitelist-report` lists them
under the whitelist entry that caused each one.

What is guaranteed depends on the kind of whitelist entry:

- **An exact domain.** Every wildcard on a parent domain is demoted. No host the
  entry allows is covered by a published entry.
- **A `*.domain` entry, or a regex that can only match hosts under particular
  domains.** In practice that is a regex that ends with a fixed domain and `$`,
  such as `/^v[0-9]+\.events\.example\.com$/`. The optimizer works out from the
  pattern which wildcards it could match a host under, and demotes each one. No
  feed has to list the host. No hostname the pattern can match is covered by a
  published entry.
- **A pattern that can match a host under any domain.** Examples are `ads.*`,
  `*analytics*` and a regex with no `$`, such as `/^track/`. Full protection
  would demote every wildcard, so these protect only hostnames that a feed
  lists. A wildcard above a listed hostname that the pattern matches is demoted.
  A hostname that no feed lists, and that only a pattern of this kind allows,
  can still be covered by a wildcard. When the input has wildcards, the run
  prints a warning that names each pattern of this kind. Ending a regex with a
  fixed domain and `$` moves it to the group above.
- **A regex the optimizer cannot analyse.** A pattern that needs a very large
  automaton, or one that uses a Unicode class such as `\p{L}`, is treated like
  the previous group, and the warning says so.

A broad pattern demotes many wildcards. `/^api\..*\.com$/` can match a host
under every `.com` domain, so it demotes every `.com` wildcard. Check the
demotion count after adding a pattern.

## Configuration

### blocklists.conf

Define blocklist sources in `blocklists.conf`:

```
url|name|category[|flags]
```

Example:

```
https://adaway.org/hosts.txt|adaway|advertising
https://someonewhocares.org/hosts/hosts|someonewhocares|comprehensive
https://raw.githubusercontent.com/you/lists/main/custom.txt|custom|malicious|abp
```

Categories: `advertising`, `tracking`, `malicious`, `suspicious`, `nsfw`,
`comprehensive`

Optional `flags` (4th field): `abp` enables ABP-style wildcard entries for that
source. On an `abp` source, the lines `||domain^` and `*.domain` block the domain
and all its subdomains (emitted as `||domain^` in the output); without the flag,
those forms flatten to an exact domain. Use only on trusted, curated sources.
ABP-style entries require Pi-hole Core ≥ 5.16 / FTL ≥ 5.22 (released 2023).

Production lists leave out any entry that a `||domain^` rule in the same list
already covers. If a list has `||example.com^`, the entries `example.com`,
`ads.example.com` and `||cdn.example.com^` are dropped, because the rule already
blocks them.

After adding or removing the `abp` flag on a source, or upgrading the optimizer,
run once with `--no-incremental`. Otherwise an unchanged source is rebuilt from
the cached file that was written under the old setting or by the old version.

### Adblock rule parsing

Adblock-style lines follow AdGuard's
[DNS filtering syntax](https://adguard-dns.io/kb/general/dns-filtering-syntax/):

- `||domain^` blocks the domain. So does `||domain^$important`.
- `||domain^$badfilter` never blocks anything. It disables the rule with the
  same text in the same source, so a source with both `||example.com^` and
  `||example.com^$badfilter` contributes neither. It does not disable rules in
  other sources, or hosts-style lines such as `0.0.0.0 example.com`.
- A rule with any other modifier is skipped. `$client`, `$denyallow`,
  `$dnstype`, `$dnsrewrite`, `$ctag` and `$respgeo` change what the rule does,
  so it no longer means "block this name". A modifier that AdGuard's reference
  does not list, such as `$third-party`, also skips the rule, as the reference
  requires.
- `@@||domain^` is an exception. It is honoured only on an `abp` source, and
  only against that source's own entries. It removes the source's entries at or
  below `domain`, and demotes the source's wildcards above `domain` to exact
  entries. A `$important` block outranks a plain exception, and a
  `@@||domain^$important` exception outranks every block. Sources without the
  flag ignore exceptions.
- Regex rules (`/regex/`) and other Adblock patterns are ignored.

An entry whose name is an IPv4 address is dropped, because Pi-hole ignores it.

Each source logs how many rules were skipped, disabled or dropped, and the
summary prints the totals.

Lines starting with `#` are ignored.

## Usage

### Basic

```bash
pihole-optimizer
```

### With Options

```bash
# Fast download with 8 threads and whitelist report
pihole-optimizer -t 8 --whitelist-report

# Custom config and output directory
pihole-optimizer -c myconfig.conf -p /var/blocklists

# Verbose logging
pihole-optimizer -v

# Dry run
pihole-optimizer --dry-run
```

### All Options

```
Usage: pihole-optimizer [OPTIONS]

Options:
  -c, --config <CONFIG>         Configuration file path [default: blocklists.conf]
  -w, --whitelist <WHITELIST>   Whitelist file path [default: whitelist.txt]
  -b, --base-dir <BASE_DIR>    Base output directory [default: pihole_blocklists]
  -p, --prod-dir <PROD_DIR>    Production output directory [default: pihole_blocklists_prod]
  -t, --threads <THREADS>      Concurrent downloads 1-16 [default: 4]
      --timeout <TIMEOUT>      HTTP timeout in seconds [default: 30]
      --skip-download          Use existing local files
      --skip-optimize          Skip creating production lists
      --no-incremental         Force re-download all lists
      --dry-run                Show what would happen without doing it
      --no-whitelist-subdomain Disable subdomain matching in whitelist
      --whitelist-report       Generate detailed whitelist match report
      --abp-lists <CATEGORIES> Also emit ABP-style variants (e.g. nsfw) that block subdomains
  -v, --verbose                Debug logging
  -q, --quiet                  Errors only
  -h, --help                   Print help
  -V, --version                Print version
```

`--abp-lists` takes a comma-separated list of categories (e.g. `--abp-lists nsfw`). For
each, the optimizer writes an additional `<category>_abp.txt` in the production directory
where every entry is in ABP form (`||domain^`) so it blocks the domain **and all its
subdomains**. Subdomains of a domain already in the file are left out, so the ABP file
is usually much shorter than the normal one. The normal `<category>.txt` is still
written. A domain with a whitelisted host under it is the one exception. It is written
as an exact entry, as [Whitelist and wildcards](#whitelist-and-wildcards) describes.

In Pi-hole, add `<category>_abp.txt` **instead of** `<category>.txt`, not alongside it.
The ABP file blocks everything the normal file blocks, so enabling both stores every
domain twice and blocks nothing extra.

ABP entries require Pi-hole Core ≥ 5.16 / FTL ≥ 5.22, and are more aggressive. Use them
for categories of dedicated domains (like NSFW) rather than lists that contain shared,
multi-tenant hosts.

`--skip-download` rebuilds the production lists from the per-source files already in the
base directory, without using the network. Use it to try different flags. Scheduled runs
don't need it, because a normal run only downloads sources that have changed.

## Output Structure

```
pihole_blocklists/              # Individual optimized lists
├── advertising/
├── tracking/
├── malicious/
├── suspicious/
├── nsfw/
└── comprehensive/

pihole_blocklists_prod/         # Combined production lists
├── all_domains.txt             # All unique domains (excludes NSFW)
├── advertising.txt
├── tracking.txt
├── malicious.txt
├── suspicious.txt
├── nsfw.txt                    # Separate — not included in all_domains.txt
├── comprehensive.txt
└── whitelist_report.txt        # (if --whitelist-report used)
```

## Using with Pi-hole

### Option 1: Use Pre-built Lists (Recommended)

Use the companion repository
[Pi-hole-Optimized-Blocklists](https://github.com/zachlagden/Pi-hole-Optimized-Blocklists)
which runs this optimizer weekly and hosts the results.

Add these URLs to Pi-hole's Adlists:

```
https://media.githubusercontent.com/media/zachlagden/Pi-hole-Optimized-Blocklists/main/lists/all_domains.txt
```

### Option 2: Self-Host

Run the optimizer and host the files on your own server, then add the URLs to
Pi-hole.

### Option 3: Local Files

```bash
sudo cp pihole_blocklists_prod/*.txt /etc/pihole/
pihole -g
```

## Performance

- 30+ blocklists, 1.6M+ unique domains processed in ~20 seconds
- Async I/O with configurable concurrency
- ~5MB self-contained binary, no runtime dependencies

## Troubleshooting

| Issue             | Solution                                   |
| ----------------- | ------------------------------------------ |
| Connection errors | Check internet, try fewer threads (`-t 2`) |
| Slow downloads    | Increase threads (`-t 8`)                  |
| Missing domains   | Check whitelist isn't too broad            |

## Contributing

Contributions welcome! Open an issue or submit a PR.

```bash
git clone https://github.com/zachlagden/Pi-hole-Blocklist-Optimizer
cd Pi-hole-Blocklist-Optimizer
cargo build
cargo test
cargo fmt --check

# Enable pre-commit hooks
git config core.hooksPath .githooks
```

## License

This project is licensed under the MIT License — see the [LICENCE](LICENCE) file
for details.

## Acknowledgements

- Blocklist maintainers listed in the configuration file
- [Pi-hole](https://pi-hole.net/) team

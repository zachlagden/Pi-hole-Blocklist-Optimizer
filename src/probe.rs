use anyhow::{Context, Result};
use regex_automata::dfa::{dense, Automaton, StartKind};
use regex_automata::nfa::thompson;
use regex_automata::util::primitives::StateID;
use regex_automata::util::{start, syntax};
use regex_automata::{Anchored, MatchKind};
use std::collections::{HashMap, HashSet};

const LABEL_BYTES: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
const DFA_SIZE_LIMIT: usize = 2 << 20;
const UNRELATED_DOMAIN: &str = "pihole-optimizer-probe.invalid";

pub struct SuffixProbe {
    dfa: dense::DFA<Vec<u32>>,
    start: StateID,
    completable: HashSet<StateID>,
}

struct Transitions {
    matches_here: bool,
    after_dot: usize,
    after_label_byte: Vec<usize>,
}

impl SuffixProbe {
    pub fn new(pattern: &str) -> Result<Self> {
        let dfa = dense::Builder::new()
            .configure(
                dense::Config::new()
                    .start_kind(StartKind::Anchored)
                    .match_kind(MatchKind::All)
                    .dfa_size_limit(Some(DFA_SIZE_LIMIT))
                    .determinize_size_limit(Some(DFA_SIZE_LIMIT)),
            )
            .syntax(syntax::Config::new().unicode(false).utf8(false))
            .thompson(thompson::Config::new().reverse(true))
            .build(&format!("(?s:.*)(?:{pattern})(?s:.*)"))
            .with_context(|| format!("cannot analyse pattern {pattern}"))?;
        let start = dfa
            .start_state(&start::Config::new().anchored(Anchored::Yes))
            .with_context(|| format!("cannot analyse pattern {pattern}"))?;
        let completable = completable_states(&dfa, start);
        Ok(Self {
            dfa,
            start,
            completable,
        })
    }

    pub fn allows_host_under(&self, domain: &str) -> bool {
        let mut state = self.start;
        for &byte in domain.as_bytes().iter().rev() {
            state = self.dfa.next_state(state, byte);
            if self.dfa.is_dead_state(state) {
                return false;
            }
        }
        self.completable.contains(&state)
    }

    pub fn allows_host_under_any_domain(&self) -> bool {
        self.allows_host_under(UNRELATED_DOMAIN)
    }
}

fn explore(dfa: &dense::DFA<Vec<u32>>, start: StateID) -> (Vec<StateID>, Vec<Transitions>) {
    let mut states = vec![start];
    let mut index: HashMap<StateID, usize> = HashMap::from([(start, 0)]);
    let mut transitions: Vec<Transitions> = Vec::new();

    while transitions.len() < states.len() {
        let state = states[transitions.len()];
        let mut intern = |next: StateID| {
            *index.entry(next).or_insert_with(|| {
                states.push(next);
                states.len() - 1
            })
        };
        let after_dot = intern(dfa.next_state(state, b'.'));
        let mut after_label_byte: Vec<usize> = LABEL_BYTES
            .iter()
            .map(|&byte| intern(dfa.next_state(state, byte)))
            .collect();
        after_label_byte.sort_unstable();
        after_label_byte.dedup();
        transitions.push(Transitions {
            matches_here: dfa.is_match_state(dfa.next_eoi_state(state)),
            after_dot,
            after_label_byte,
        });
    }
    (states, transitions)
}

fn completable_states(dfa: &dense::DFA<Vec<u32>>, start: StateID) -> HashSet<StateID> {
    let (states, transitions) = explore(dfa, start);
    let mut completes_mid_label = vec![false; states.len()];
    let can_start_label = |state: usize, completes_mid_label: &[bool]| {
        transitions[state]
            .after_label_byte
            .iter()
            .any(|&next| completes_mid_label[next])
    };
    let completes_at_label_boundary = |state: usize, completes_mid_label: &[bool]| {
        transitions[state].matches_here
            || can_start_label(transitions[state].after_dot, completes_mid_label)
    };

    let mut changed = true;
    while changed {
        changed = false;
        for state in (0..states.len()).rev() {
            if !completes_mid_label[state]
                && (completes_at_label_boundary(state, &completes_mid_label)
                    || can_start_label(state, &completes_mid_label))
            {
                completes_mid_label[state] = true;
                changed = true;
            }
        }
    }

    states
        .iter()
        .enumerate()
        .filter(|(state, _)| completes_at_label_boundary(*state, &completes_mid_label))
        .map(|(_, id)| *id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    fn probe(pattern: &str) -> SuffixProbe {
        SuffixProbe::new(pattern).unwrap()
    }

    #[test]
    fn anchored_literal_matches_only_its_ancestors_and_itself() {
        let p = probe(r"^cdn\.example\.com$");
        assert!(p.allows_host_under("cdn.example.com"));
        assert!(p.allows_host_under("example.com"));
        assert!(p.allows_host_under("com"));
        assert!(!p.allows_host_under("a.cdn.example.com"));
        assert!(!p.allows_host_under("ads.example.com"));
        assert!(!p.allows_host_under("ample.com"));
        assert!(!p.allows_host_under("example.org"));
        assert!(!p.allows_host_under_any_domain());
    }

    #[test]
    fn suffix_pattern_matches_ancestors_and_descendants() {
        let p = probe(r"(\.|^)reddit\.com$");
        assert!(p.allows_host_under("reddit.com"));
        assert!(p.allows_host_under("old.reddit.com"));
        assert!(p.allows_host_under("com"));
        assert!(!p.allows_host_under("notreddit.com"));
        assert!(!p.allows_host_under("reddit.com.example.net"));
        assert!(!p.allows_host_under_any_domain());
    }

    #[test]
    fn label_shaped_pattern_respects_label_boundaries() {
        let p = probe(r"^v[0-9]+\.events\.data\.microsoft\.com$");
        assert!(p.allows_host_under("events.data.microsoft.com"));
        assert!(p.allows_host_under("microsoft.com"));
        assert!(p.allows_host_under("v10.events.data.microsoft.com"));
        assert!(!p.allows_host_under("x.events.data.microsoft.com"));
        assert!(!p.allows_host_under("a.v10.events.data.microsoft.com"));
        assert!(!p.allows_host_under("settings.data.microsoft.com"));
    }

    #[test]
    fn alternation_and_optional_groups() {
        let p = probe(r"^((www|web)\.)?whatsapp\.(com|net)$");
        assert!(p.allows_host_under("whatsapp.com"));
        assert!(p.allows_host_under("whatsapp.net"));
        assert!(p.allows_host_under("www.whatsapp.net"));
        assert!(p.allows_host_under("net"));
        assert!(!p.allows_host_under("api.whatsapp.com"));
        assert!(!p.allows_host_under("whatsapp.org"));
    }

    #[test]
    fn glob_translation_matches_under_the_named_domain_only() {
        let p = probe(r"^.*\.skype\.com$");
        assert!(p.allows_host_under("skype.com"));
        assert!(p.allows_host_under("a.skype.com"));
        assert!(p.allows_host_under("com"));
        assert!(!p.allows_host_under("skype.net"));
        assert!(!p.allows_host_under("myskype.com"));
        assert!(!p.allows_host_under_any_domain());
    }

    #[test]
    fn patterns_without_a_fixed_suffix_match_under_any_domain() {
        for pattern in [
            r"[a-z]\.thumbs\.redditmedia\.com",
            r"^ads\..*$",
            r"^.*analytics.*$",
            r".*\.ads\..*$",
            r"^track",
        ] {
            assert!(probe(pattern).allows_host_under_any_domain(), "{pattern}");
        }
    }

    #[test]
    fn tld_wide_pattern_is_bound_to_its_tld() {
        let p = probe(r"^api\..*\.com$");
        assert!(p.allows_host_under("example.com"));
        assert!(p.allows_host_under("a.b.example.com"));
        assert!(!p.allows_host_under("example.net"));
        assert!(!p.allows_host_under_any_domain());
    }

    #[test]
    fn unsupported_pattern_is_an_error() {
        assert!(SuffixProbe::new(r"(").is_err());
        assert!(SuffixProbe::new(r"(?u:\b)x").is_err());
        assert!(SuffixProbe::new(r"^\p{L}+\.example\.com$").is_err());
    }

    #[test]
    fn oversized_automaton_is_an_error() {
        assert!(SuffixProbe::new(r"^.{30}a.*\.example\.com$").is_err());
    }

    #[test]
    fn ascii_word_boundary_is_supported() {
        let p = probe(r"\bcdn\.example\.com$");
        assert!(p.allows_host_under("example.com"));
        assert!(!p.allows_host_under("example.org"));
    }

    #[test]
    fn never_misses_a_host_the_regex_matches() {
        let patterns = [
            r"^cdn\.example\.com$",
            r"(\.|^)example\.com$",
            r"^a[0-9]?\.b\.example\.(com|net)$",
            r"^.*\.b\.example\.com$",
            r"^([a-z0-9-]+\.)?example\.net$",
            r"b\.example\.com$",
            r"^x-[a-z]+\.example\.com$",
        ];
        let labels = ["a", "a1", "b", "x-y", "cdn", "example", "com", "net"];
        let mut hosts: Vec<String> = Vec::new();
        for first in labels {
            for second in labels {
                hosts.push(format!("{first}.{second}"));
                for third in labels {
                    hosts.push(format!("{first}.{second}.{third}"));
                    for fourth in labels {
                        hosts.push(format!("{first}.{second}.{third}.{fourth}"));
                    }
                }
            }
        }

        for pattern in patterns {
            let regex = Regex::new(pattern).unwrap();
            let p = probe(pattern);
            let matched: Vec<&String> = hosts.iter().filter(|h| regex.is_match(h)).collect();
            for domain in &hosts {
                let suffix = format!(".{domain}");
                let expected = matched.iter().any(|h| *h == domain || h.ends_with(&suffix));
                if expected {
                    assert!(p.allows_host_under(domain), "{pattern} under {domain}");
                }
            }
        }
    }
}

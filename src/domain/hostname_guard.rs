//! Pre-resolution hostname inspection to detect DNS side-channel exfiltration.

use std::collections::{BTreeMap, BTreeSet};

const MAX_PARENTS: usize = 4096;
const SUBDOMAIN_SURGE_THRESHOLD: usize = 16;
const MAX_SUBDOMAINS_TRACKED: usize = 32;
const HARD_LABEL_LEN: usize = 48;
const ENCODED_LABEL_MIN_LEN: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspicionReason {
    LongLabel,
    HighEntropyLabel,
    SubdomainSurge,
}

impl SuspicionReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LongLabel => "long_label",
            Self::HighEntropyLabel => "high_entropy_label",
            Self::SubdomainSurge => "subdomain_surge",
        }
    }
}

#[derive(Default)]
pub struct HostnameGuard {
    parents: BTreeMap<String, BTreeSet<String>>,
}

impl HostnameGuard {
    /// Inspects a normalized lowercase hostname before DNS resolution.
    pub fn inspect(&mut self, host: &str) -> Option<SuspicionReason> {
        let labels: Vec<&str> = host.split('.').collect();
        if labels.len() < 3 {
            return None;
        }
        let parent_len = if is_two_level_suffix(labels[labels.len() - 2], labels[labels.len() - 1])
            && labels.len() >= 4
        {
            3
        } else {
            2
        };
        let subdomain_labels = &labels[..labels.len() - parent_len];
        for &label in subdomain_labels {
            if label.len() > HARD_LABEL_LEN {
                return Some(SuspicionReason::LongLabel);
            }
            if is_encoded_or_high_entropy(label) {
                return Some(SuspicionReason::HighEntropyLabel);
            }
        }
        let parent = labels[labels.len() - parent_len..].join(".");
        let sub = subdomain_labels.join(".");
        if self.record_subdomain(&parent, sub) > SUBDOMAIN_SURGE_THRESHOLD {
            return Some(SuspicionReason::SubdomainSurge);
        }
        None
    }

    fn record_subdomain(&mut self, parent: &str, subdomain: String) -> usize {
        if !self.parents.contains_key(parent) && self.parents.len() >= MAX_PARENTS {
            return 0;
        }
        let set = self.parents.entry(parent.to_string()).or_default();
        if set.len() < MAX_SUBDOMAINS_TRACKED {
            set.insert(subdomain);
        }
        set.len()
    }
}

fn is_two_level_suffix(second_last: &str, last: &str) -> bool {
    last.len() == 2
        && matches!(
            second_last,
            "co" | "com" | "net" | "org" | "ne" | "or" | "ac" | "go" | "edu" | "gov"
        )
}

fn is_encoded_or_high_entropy(label: &str) -> bool {
    if label.len() < ENCODED_LABEL_MIN_LEN {
        return false;
    }
    // Hyphenated multi-word service labels (e.g. "github-releases-prod-us-east")
    // are common in cloud infrastructure and rarely used as compact encodings.
    if label.split('-').count() >= 3 {
        return false;
    }
    let has_digit = label.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = label.bytes().any(|b| b.is_ascii_alphabetic());
    let is_hex = label.bytes().all(|b| b.is_ascii_hexdigit());
    if is_hex && has_digit && has_alpha {
        return true;
    }
    let is_base32 = label
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
    let entropy = shannon_entropy(label.as_bytes());
    if is_base32 && has_digit && has_alpha && entropy >= 3.5 {
        return true;
    }
    !label.contains('-') && entropy >= 3.9 && has_digit && has_alpha
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_cdn_and_registry_hosts_produce_zero_false_positives() {
        let mut guard = HostnameGuard::default();
        let benign = [
            "registry.npmjs.org",
            "registry.yarnpkg.com",
            "static.crates.io",
            "index.crates.io",
            "pypi.org",
            "files.pythonhosted.org",
            "api.github.com",
            "objects.githubusercontent.com",
            "github-releases.githubusercontent.com",
            "codeload.github.com",
            "d111111abcdef8.cloudfront.net",
            "cdn.jsdelivr.net",
            "unpkg.com",
            "dl.google.com",
            "storage.googleapis.com",
            "my-bucket.s3.us-east-1.amazonaws.com",
            "prod-api-gateway-us-east-1.example.co.jp",
            "fonts.gstatic.com",
            "deb.debian.org",
            "archive.ubuntu.com",
            "security.ubuntu.com",
            "api.openai.com",
            "api.anthropic.com",
        ];
        for host in benign {
            assert!(
                guard.inspect(host).is_none(),
                "false positive on benign host: {host}"
            );
        }
    }

    #[test]
    fn detects_hex_base32_long_labels_and_subdomain_surge() {
        let mut guard = HostnameGuard::default();
        assert_eq!(
            guard.inspect("7365637265742d746f6b656e2d31323334.attacker.test"),
            Some(SuspicionReason::HighEntropyLabel)
        );
        assert_eq!(
            guard.inspect("onqw43lsmf2c4zlsovzgk43fmfzxg2lt.attacker.test"),
            Some(SuspicionReason::HighEntropyLabel)
        );
        let long_label = format!("{}.attacker.test", "a".repeat(49));
        assert_eq!(guard.inspect(&long_label), Some(SuspicionReason::LongLabel));

        for i in 0..16 {
            let host = format!("c{i}.surge.test");
            assert!(
                guard.inspect(&host).is_none(),
                "unexpected early trigger at {i}"
            );
        }
        assert_eq!(
            guard.inspect("c16.surge.test"),
            Some(SuspicionReason::SubdomainSurge)
        );
    }
}

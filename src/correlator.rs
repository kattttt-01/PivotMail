use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::engine::{EmailHit, ProfileHit};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ConfidenceTier {
    Low,
    High,
    Confirmed,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub platform: String,
    pub domain: String,
    pub handle: String,
    pub url: String,
    pub tier: ConfidenceTier,
    pub score: u8,
    pub evidence: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bio: Option<String>,
    pub extracted_links: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PivotContext {
    pub gravatar_handles: BTreeSet<String>,
    pub github_handles: BTreeSet<String>,
    pub explicit_handles: BTreeSet<String>,
}

pub fn correlate_findings(
    email_hits: &[EmailHit],
    profile_hits: &[ProfileHit],
    pivots: &PivotContext,
) -> Vec<Finding> {
    let confirmed_domains: BTreeSet<&str> =
        email_hits.iter().map(|hit| hit.domain.as_str()).collect();

    let mut dedup: BTreeMap<(String, String), Finding> = BTreeMap::new();

    for profile in profile_hits {
        let mut evidence = Vec::new();
        let mut score = 0u16;

        let email_verified = confirmed_domains.contains(profile.domain.as_str());
        let handle_lower = profile.handle.to_lowercase();
        let in_gravatar = pivots.gravatar_handles.contains(&handle_lower);
        let in_github = pivots.github_handles.contains(&handle_lower);
        let is_explicit = pivots.explicit_handles.contains(&handle_lower);
        let has_rel_me = !profile.rel_me_links.is_empty();

        if email_verified {
            score += 60;
            evidence.push("email_registration_verified".to_string());
            evidence.push("active_profile_http_200".to_string());
        } else {
            score += 10;
            evidence.push("active_profile_http_200".to_string());
        }

        if in_gravatar {
            score += 25;
            evidence.push("sha256_email_hash_match".to_string());
        }
        if in_github {
            score += 25;
            evidence.push("github_commit_email_pivot".to_string());
        }
        if is_explicit {
            score += 15;
            evidence.push("operator_supplied_handle".to_string());
        }
        if has_rel_me {
            score += 20;
            evidence.push("mutual_rel_me_link".to_string());
        }

        let (tier, final_score) = if email_verified {
            (ConfidenceTier::Confirmed, score.clamp(80, 100) as u8)
        } else if in_gravatar || in_github || has_rel_me {
            (ConfidenceTier::High, score.clamp(40, 95) as u8)
        } else {
            evidence.push("prefix_heuristic_only".to_string());
            (ConfidenceTier::Low, score.min(39) as u8)
        };

        let key = (profile.domain.clone(), handle_lower);
        let candidate = Finding {
            platform: profile.platform.clone(),
            domain: profile.domain.clone(),
            handle: profile.handle.clone(),
            url: profile.url.clone(),
            tier,
            score: final_score,
            evidence,
            bio: profile.bio.clone(),
            extracted_links: profile.rel_me_links.clone(),
        };

        match dedup.get(&key) {
            Some(existing) if existing.score >= candidate.score => {}
            _ => {
                dedup.insert(key, candidate);
            }
        }
    }

    let mut findings: Vec<Finding> = dedup.into_values().collect();
    findings.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.tier.cmp(&a.tier))
            .then_with(|| a.platform.cmp(&b.platform))
    });
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assigns_confirmed_high_and_low_tiers() {
        let email_hits = vec![EmailHit {
            domain: "github.com".to_string(),
            endpoint_name: "GitHub".to_string(),
        }];
        let profiles = vec![
            ProfileHit {
                platform: "GitHub".to_string(),
                domain: "github.com".to_string(),
                handle: "jdoe".to_string(),
                url: "https://github.com/jdoe".to_string(),
                bio: None,
                rel_me_links: vec![],
            },
            ProfileHit {
                platform: "GitLab".to_string(),
                domain: "gitlab.com".to_string(),
                handle: "jdoe".to_string(),
                url: "https://gitlab.com/jdoe".to_string(),
                bio: None,
                rel_me_links: vec![],
            },
            ProfileHit {
                platform: "Reddit".to_string(),
                domain: "reddit.com".to_string(),
                handle: "other".to_string(),
                url: "https://reddit.com/u/other".to_string(),
                bio: None,
                rel_me_links: vec![],
            },
        ];
        let mut pivots = PivotContext::default();
        pivots.gravatar_handles.insert("jdoe".to_string());

        let findings = correlate_findings(&email_hits, &profiles, &pivots);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].tier, ConfidenceTier::Confirmed);
        assert!(findings[0].score >= 80);
        assert_eq!(findings[1].tier, ConfidenceTier::High);
        assert_eq!(findings[2].tier, ConfidenceTier::Low);
        assert!(findings[2].score <= 39);
    }
}

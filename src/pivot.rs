use std::collections::BTreeSet;

use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Default)]
pub struct GravatarPivot {
    pub preferred_username: Option<String>,
    pub account_urls: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GravatarResponse {
    entry: Option<Vec<GravatarEntry>>,
}

#[derive(Debug, Deserialize)]
struct GravatarEntry {
    #[serde(rename = "preferredUsername")]
    preferred_username: Option<String>,
    accounts: Option<Vec<GravatarAccount>>,
}

#[derive(Debug, Deserialize)]
struct GravatarAccount {
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubSearchResponse {
    items: Option<Vec<GitHubUser>>,
}

#[derive(Debug, Deserialize)]
struct GitHubUser {
    login: String,
}

pub fn email_sha256(email: &str) -> String {
    let normalized = email.trim().to_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    hex::encode(digest)
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn is_valid_email(email: &str) -> bool {
    let trimmed = email.trim();
    let mut parts = trimmed.split('@');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(local), Some(domain), None) => {
            !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
        }
        _ => false,
    }
}

pub fn generate_handle_variants(email: &str) -> Vec<String> {
    let local = email
        .trim()
        .split('@')
        .next()
        .unwrap_or_default()
        .to_lowercase();
    let local = local.split('+').next().unwrap_or(&local);

    let mut unique = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut push = |candidate: String| {
        let clean = candidate.trim().to_string();
        if !clean.is_empty() && unique.insert(clean.clone()) {
            ordered.push(clean);
        }
    };

    push(local.to_string());
    push(local.replace('.', ""));
    push(local.replace('.', "_"));
    push(local.replace('.', "-"));
    if local.contains('_') {
        push(local.replace('_', ""));
        push(local.replace('_', "-"));
    }
    if local.contains('-') {
        push(local.replace('-', ""));
        push(local.replace('-', "_"));
    }

    ordered
}

pub async fn fetch_gravatar_pivot(client: &Client, email_hash: &str) -> Option<GravatarPivot> {
    let url = format!("https://gravatar.com/{email_hash}.json");
    let response = client.get(url).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let parsed: GravatarResponse = response.json().await.ok()?;
    let entry = parsed.entry?.into_iter().next()?;
    let account_urls = entry
        .accounts
        .unwrap_or_default()
        .into_iter()
        .filter_map(|acc| acc.url)
        .collect();

    Some(GravatarPivot {
        preferred_username: entry.preferred_username,
        account_urls,
    })
}

pub async fn fetch_github_pivot(client: &Client, email: &str) -> Vec<String> {
    let encoded = percent_encode(email.trim());
    let url = format!("https://api.github.com/search/users?q={encoded}+in:email");
    let Ok(response) = client
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    else {
        return Vec::new();
    };
    if !response.status().is_success() {
        return Vec::new();
    }
    let Ok(parsed) = response.json::<GitHubSearchResponse>().await else {
        return Vec::new();
    };

    parsed
        .items
        .unwrap_or_default()
        .into_iter()
        .map(|user| user.login)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_normalized_email() {
        let lower = email_sha256("test@example.com");
        let mixed = email_sha256("  Test@Example.COM  ");
        assert_eq!(lower, mixed);
        assert_eq!(lower.len(), 64);
    }

    #[test]
    fn validates_email_format() {
        assert!(is_valid_email("john.doe@example.com"));
        assert!(!is_valid_email("invalid-email"));
        assert!(!is_valid_email("a@b"));
        assert!(!is_valid_email("a@b@c.com"));
    }

    #[test]
    fn builds_deduplicated_variants() {
        let variants = generate_handle_variants("john.doe+sec@example.com");
        assert!(variants.contains(&"john.doe".to_string()));
        assert!(variants.contains(&"johndoe".to_string()));
        assert!(variants.contains(&"john_doe".to_string()));
        assert!(variants.contains(&"john-doe".to_string()));
    }
}

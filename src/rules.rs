use std::fs;
use std::path::Path;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct EmailEndpointRule {
    pub name: String,
    pub domain: String,
    #[serde(default = "default_method")]
    pub method: String,
    pub url_template: String,
    #[serde(default = "default_status")]
    pub expected_status: u16,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PlatformRule {
    pub name: String,
    pub domain: String,
    pub url_template: String,
    #[serde(default = "default_status")]
    pub expected_status: u16,
    #[serde(default)]
    pub error_strings: Vec<String>,
    pub bio_selector: Option<String>,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_ms: u64,
}

#[derive(Debug, Deserialize)]
struct EmailRuleFile {
    #[serde(default)]
    endpoint: Vec<EmailEndpointRule>,
}

#[derive(Debug, Deserialize)]
struct PlatformRuleFile {
    #[serde(default)]
    platform: Vec<PlatformRule>,
}

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub email_endpoints: Vec<EmailEndpointRule>,
    pub handle_platforms: Vec<PlatformRule>,
}

fn default_method() -> String {
    "GET".to_string()
}

fn default_status() -> u16 {
    200
}

fn default_rate_limit() -> u64 {
    200
}

pub fn load_rules(rules_dir: &Path) -> Result<RuleSet, String> {
    let email_path = rules_dir.join("email_endpoints.toml");
    let platform_path = rules_dir.join("handle_platforms.toml");

    let email_endpoints = if email_path.exists() {
        let content = fs::read_to_string(&email_path)
            .map_err(|err| format!("Failed reading {}: {err}", email_path.display()))?;
        parse_email_rules(&content)?
    } else {
        Vec::new()
    };

    let handle_platforms = if platform_path.exists() {
        let content = fs::read_to_string(&platform_path)
            .map_err(|err| format!("Failed reading {}: {err}", platform_path.display()))?;
        parse_platform_rules(&content)?
    } else {
        Vec::new()
    };

    if email_endpoints.is_empty() && handle_platforms.is_empty() {
        return Err(format!(
            "No valid TOML rules loaded from {}",
            rules_dir.display()
        ));
    }

    Ok(RuleSet {
        email_endpoints,
        handle_platforms,
    })
}

pub fn parse_email_rules(source: &str) -> Result<Vec<EmailEndpointRule>, String> {
    let file: EmailRuleFile =
        toml::from_str(source).map_err(|err| format!("Invalid email_endpoints.toml: {err}"))?;
    for rule in &file.endpoint {
        validate_common(&rule.name, &rule.domain, &rule.url_template, rule.expected_status)?;
        let method = rule.method.to_ascii_uppercase();
        if method != "GET" && method != "POST" {
            return Err(format!(
                "Rule '{}': unsupported HTTP method '{}'",
                rule.name, rule.method
            ));
        }
    }
    Ok(file.endpoint)
}

pub fn parse_platform_rules(source: &str) -> Result<Vec<PlatformRule>, String> {
    let file: PlatformRuleFile =
        toml::from_str(source).map_err(|err| format!("Invalid handle_platforms.toml: {err}"))?;
    for rule in &file.platform {
        validate_common(&rule.name, &rule.domain, &rule.url_template, rule.expected_status)?;
        if !rule.url_template.contains("{handle}") {
            return Err(format!(
                "Rule '{}': url_template must contain '{{handle}}'",
                rule.name
            ));
        }
        if has_missing_slash_before_handle(&rule.url_template) {
            return Err(format!(
                "Rule '{}': missing '/' before '{{handle}}' in '{}'",
                rule.name, rule.url_template
            ));
        }
    }
    Ok(file.platform)
}

fn validate_common(name: &str, domain: &str, url: &str, status: u16) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("Rule is missing a non-empty 'name'".to_string());
    }
    if domain.trim().is_empty() {
        return Err(format!("Rule '{name}' is missing a non-empty 'domain'"));
    }
    if url.trim().is_empty() {
        return Err(format!("Rule '{name}' is missing a non-empty 'url_template'"));
    }
    if !(100..=599).contains(&status) {
        return Err(format!(
            "Rule '{name}': expected_status {status} is outside HTTP 100..=599"
        ));
    }
    Ok(())
}

fn has_missing_slash_before_handle(url: &str) -> bool {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    match without_scheme.find("{handle}") {
        Some(idx) => !without_scheme[..idx].contains('/'),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_platform_rule() {
        let toml_src = r#"
[[platform]]
name = "GitLab"
domain = "gitlab.com"
url_template = "https://gitlab.com/{handle}"
expected_status = 200
error_strings = ["Sign in", "404 Not Found"]
bio_selector = "div.profile-user-bio"
rate_limit_ms = 200
"#;
        let rules = parse_platform_rules(toml_src).expect("should parse valid platform rule");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "GitLab");
    }

    #[test]
    fn rejects_missing_slash_before_handle() {
        let broken = r#"
[[platform]]
name = "GitLab"
domain = "gitlab.com"
url_template = "https://gitlab.com{handle}"
expected_status = 200
"#;
        let err = parse_platform_rules(broken).expect_err("must reject invalid url_template");
        assert!(err.contains("missing '/'"));
    }
}

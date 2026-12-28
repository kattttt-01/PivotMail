use std::sync::Arc;
use std::time::Duration;

use reqwest::{Client, Proxy, StatusCode};
use scraper::{Html, Selector};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::sleep;

use crate::pivot::percent_encode;
use crate::rules::{EmailEndpointRule, PlatformRule};

pub const TOR_PROXY_URL: &str = "socks5h://127.0.0.1:9050";

#[derive(Debug, Clone)]
pub struct EmailHit {
    pub domain: String,
    pub endpoint_name: String,
}

#[derive(Debug, Clone)]
pub struct ProfileHit {
    pub platform: String,
    pub domain: String,
    pub handle: String,
    pub url: String,
    pub bio: Option<String>,
    pub rel_me_links: Vec<String>,
}

pub fn build_http_client(use_tor: bool) -> Result<Client, String> {
    let mut builder = Client::builder()
        .user_agent("PivotMail/0.4 (+https://github.com/kattttt-01/PivotMail)")
        .timeout(Duration::from_secs(12))
        .pool_max_idle_per_host(10)
        .redirect(reqwest::redirect::Policy::limited(5));

    if use_tor {
        let proxy =
            Proxy::all(TOR_PROXY_URL).map_err(|err| format!("Invalid Tor proxy config: {err}"))?;
        builder = builder.proxy(proxy);
    }

    builder
        .build()
        .map_err(|err| format!("Failed building HTTP client: {err}"))
}

pub async fn run_email_checks(
    client: Client,
    rules: Vec<EmailEndpointRule>,
    email: String,
    email_hash: String,
    concurrency: usize,
) -> (Vec<EmailHit>, usize) {
    let semaphore = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut set = JoinSet::new();

    for rule in rules {
        let client = client.clone();
        let semaphore = Arc::clone(&semaphore);
        let email = email.clone();
        let email_hash = email_hash.clone();

        set.spawn(async move {
            let Ok(_permit) = semaphore.acquire_owned().await else {
                return Err(());
            };
            if rule.rate_limit_ms > 0 {
                sleep(Duration::from_millis(rule.rate_limit_ms.min(2_000))).await;
            }
            let url = rule
                .url_template
                .replace("{email}", &percent_encode(&email))
                .replace("{email_sha256}", &email_hash);

            let response = send_with_backoff(&client, &rule.method, &url).await?;
            if response.status().as_u16() != rule.expected_status {
                return Ok(None);
            }

            // GitHub Search API returns HTTP 200 even when total_count == 0.
            if rule.domain.eq_ignore_ascii_case("github.com") {
                let body = response.text().await.map_err(|_| ())?;
                let has_results = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("total_count")?.as_u64())
                    .is_some_and(|count| count > 0);
                if !has_results {
                    return Ok(None);
                }
            }

            Ok(Some(EmailHit {
                domain: rule.domain.to_lowercase(),
                endpoint_name: rule.name,
            }))
        });
    }

    let mut hits = Vec::new();
    let mut errors = 0usize;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(Some(hit))) => hits.push(hit),
            Ok(Ok(None)) => {}
            Ok(Err(())) | Err(_) => errors += 1,
        }
    }
    (hits, errors)
}

pub async fn run_handle_scans(
    client: Client,
    rules: Vec<PlatformRule>,
    handles: Vec<String>,
    concurrency: usize,
) -> (Vec<ProfileHit>, usize) {
    let semaphore = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut set = JoinSet::new();

    for handle in handles {
        for rule in &rules {
            let client = client.clone();
            let semaphore = Arc::clone(&semaphore);
            let rule = rule.clone();
            let handle = handle.clone();

            set.spawn(async move {
                let Ok(_permit) = semaphore.acquire_owned().await else {
                    return Err(());
                };
                if rule.rate_limit_ms > 0 {
                    sleep(Duration::from_millis(rule.rate_limit_ms.min(2_000))).await;
                }
                let url = rule
                    .url_template
                    .replace("{handle}", &percent_encode(&handle));

                let response = send_with_backoff(&client, "GET", &url).await?;
                if response.status().as_u16() != rule.expected_status {
                    return Ok(None);
                }

                let body = response.text().await.map_err(|_| ())?;
                let lower_body = body.to_lowercase();
                let is_soft_404 = rule
                    .error_strings
                    .iter()
                    .any(|marker| lower_body.contains(&marker.to_lowercase()));
                if is_soft_404 {
                    return Ok(None);
                }

                let (bio, rel_me_links) = parse_profile_html(&body, rule.bio_selector.as_deref());
                Ok(Some(ProfileHit {
                    platform: rule.name,
                    domain: rule.domain.to_lowercase(),
                    handle,
                    url,
                    bio,
                    rel_me_links,
                }))
            });
        }
    }

    let mut hits = Vec::new();
    let mut errors = 0usize;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(Some(hit))) => hits.push(hit),
            Ok(Ok(None)) => {}
            Ok(Err(())) | Err(_) => errors += 1,
        }
    }
    (hits, errors)
}

async fn send_with_backoff(
    client: &Client,
    method: &str,
    url: &str,
) -> Result<reqwest::Response, ()> {
    let is_post = method.eq_ignore_ascii_case("POST");
    let mut delay_ms = 350u64;

    for attempt in 0..2 {
        let request = if is_post {
            client.post(url)
        } else {
            client.get(url)
        };
        let response = request.send().await.map_err(|_| ())?;
        let status = response.status();
        if (status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE)
            && attempt == 0
        {
            sleep(Duration::from_millis(delay_ms)).await;
            delay_ms *= 2;
            continue;
        }
        return Ok(response);
    }

    Err(())
}

// Keep HTML parsing synchronous so Tokio futures stay Send.
fn parse_profile_html(body: &str, bio_selector: Option<&str>) -> (Option<String>, Vec<String>) {
    let document = Html::parse_document(body);

    let bio = bio_selector.and_then(|raw_sel| {
        let selector = Selector::parse(raw_sel).ok()?;
        let text = document
            .select(&selector)
            .next()?
            .text()
            .collect::<Vec<_>>()
            .join(" ");
        let trimmed = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    });

    let rel_me_links = Selector::parse(r#"a[rel~="me"]"#)
        .ok()
        .map(|selector| {
            document
                .select(&selector)
                .filter_map(|el| el.value().attr("href").map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    (bio, rel_me_links)
}

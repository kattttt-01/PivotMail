# Contributing to PivotMail

Thanks for helping improve **PivotMail**!

## Adding a New Platform Rule (No Rust Required)

1. Open `rules/handle_platforms.toml` (or `rules/email_endpoints.toml`).
2. Append a new table entry with HTTPS, explicit `error_strings`, and conservative `rate_limit_ms`:

```toml
[[platform]]
name = "GitLab"
domain = "gitlab.com"
url_template = "https://gitlab.com/{handle}"
expected_status = 200
error_strings = ["Sign in", "404 Not Found"]
bio_selector = "div.profile-user-bio"
rate_limit_ms = 200
```

3. Verify the rule against at least one known active profile and one non-existent handle to prevent soft-404 false positives.
4. Run `cargo test` before opening your Pull Request.

## Code Contributions

Before submitting Rust changes, make sure these checks pass locally:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

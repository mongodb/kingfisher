use kingfisher_core::url::Url;
use kingfisher_scanner::validation::{
    http_client::{self, StatusCode},
    limits::ResourceTimeout,
};
use std::{collections::HashSet, env, str::FromStr, time::Duration};

use crate::progress::{ProgressBar, ProgressStyle};
use anyhow::{Result, anyhow};
use log::warn;
use serde_json::Value;

use crate::{git_host, git_url::GitUrl, validation::GLOBAL_USER_AGENT};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoType {
    All,
    Source,
    Fork,
}

impl RepoType {
    fn allows(self, is_fork: bool) -> bool {
        match self {
            RepoType::All => true,
            RepoType::Source => !is_fork,
            RepoType::Fork => is_fork,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RepoSpecifiers {
    pub user: Vec<String>,
    pub organization: Vec<String>,
    pub all_organizations: bool,
    pub repo_filter: RepoType,
    pub exclude_repos: Vec<String>,
}

impl RepoSpecifiers {
    pub fn is_empty(&self) -> bool {
        self.user.is_empty() && self.organization.is_empty() && !self.all_organizations
    }
}

#[derive(Debug)]
struct GiteaRepository {
    id: Option<u64>,
    full_name: String,
    clone_url: String,
    fork: bool,
}

impl GiteaRepository {
    fn from_value(value: &Value) -> Result<Self> {
        let obj = value.as_object().ok_or_else(|| anyhow!("expected Gitea repository object"))?;
        let id = match obj.get("id") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| anyhow!("invalid integer field `id`"))?),
        };
        let full_name = obj
            .get("full_name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing string field `full_name`"))?
            .to_owned();
        let clone_url = obj
            .get("clone_url")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing string field `clone_url`"))?
            .to_owned();
        let fork = match obj.get("fork") {
            None => false,
            Some(v) => v.as_bool().ok_or_else(|| anyhow!("invalid boolean field `fork`"))?,
        };
        Ok(Self { id, full_name, clone_url, fork })
    }
}

#[derive(Debug)]
struct GiteaOrganization {
    username: String,
}

impl GiteaOrganization {
    fn from_value(value: &Value) -> Result<Self> {
        let username = value
            .as_object()
            .and_then(|obj| obj.get("username"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing string field `username`"))?
            .to_owned();
        Ok(Self { username })
    }
}

fn normalize_repo_identifier(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let without_git = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let mut parts = without_git.split('/').filter(|segment| !segment.is_empty());
    let owner = parts.next()?;
    let repo = parts.next()?;
    Some(format!("{}/{}", owner.to_lowercase(), repo.to_lowercase()))
}

fn parse_excluded_repo(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(url) = Url::parse(trimmed)
        && let Some(name) = normalize_repo_identifier(url.path())
    {
        return Some(name);
    }

    if let Some(idx) = trimmed.rfind(':')
        && let Some(name) = normalize_repo_identifier(&trimmed[idx + 1..])
    {
        return Some(name);
    }

    normalize_repo_identifier(trimmed)
}

fn build_exclude_matcher(exclude_repos: &[String]) -> git_host::ExcludeMatcher {
    git_host::build_exclude_matcher(exclude_repos, parse_excluded_repo, "Gitea")
}

fn should_exclude_repo(repo: &GiteaRepository, excludes: &git_host::ExcludeMatcher) -> bool {
    if excludes.is_empty() {
        return false;
    }
    excludes.matches(&repo.full_name.to_lowercase())
}

pub(crate) fn fetch_repository_id(
    repo_url: &GitUrl,
    api_url: &Url,
    ignore_certs: bool,
) -> Result<Option<git_host::RepositoryId>> {
    let Some(path) = git_host::repository_path(repo_url, api_url, "gitea.com", "/api/v1") else {
        return Ok(None);
    };
    if path.split('/').count() != 2 {
        return Ok(None);
    }
    let mut base = api_url.clone();
    base.set_path(&format!("{}/", base.path().trim_end_matches('/')));
    let client = git_host::repository_metadata_client(ignore_certs)?;
    let mut request = client.get(base.join(&format!("repos/{path}"))?);
    if let Some(token) = env::var("KF_GITEA_TOKEN").ok().filter(|token| !token.is_empty()) {
        request = request.header("Authorization", format!("token {token}"));
    }
    git_host::repository_id_response(request, "id")
}

const MAX_GITEA_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_GITEA_PAGES: u32 = 10_000;

fn fetch_paginated_repos(
    client: &http_client::Client,
    token: Option<&str>,
    mut url: Url,
    repo_filter: RepoType,
    excludes: &git_host::ExcludeMatcher,
    progress: Option<&ProgressBar>,
    on_repo: &mut (dyn FnMut(&str, Option<u64>) -> Result<()> + Send),
) -> Result<Vec<String>> {
    let mut page = 1u32;
    let mut repos = Vec::new();
    let mut seen_page_hashes: HashSet<[u8; 32]> = HashSet::new();
    let mut seen_repo_keys: HashSet<(Option<u64>, String)> = HashSet::new();
    loop {
        if page > MAX_GITEA_PAGES {
            return Err(anyhow!(
                "Gitea pagination for {} exceeded maximum page limit ({})",
                url,
                MAX_GITEA_PAGES
            ));
        }
        url.query_pairs_mut()
            .clear()
            .append_pair("page", &page.to_string())
            .append_pair("limit", "50");
        if let Some(pb) = progress {
            pb.set_message(format!("Fetching Gitea repositories (page {page})"));
        }
        let mut req = client.get(url.clone()).header("User-Agent", GLOBAL_USER_AGENT.as_str());
        if let Some(token) = token {
            req = req.header("Authorization", format!("token {token}"));
        }
        let resp = req.send()?;
        match resp.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => {
                warn!("Gitea endpoint {} returned 404", url);
                break;
            }
            status => {
                return Err(anyhow!("Failed to fetch repositories from {} (status {status})", url));
            }
        }
        let body = crate::util::read_response_bytes_limited(resp, MAX_GITEA_RESPONSE_BYTES)?;
        let raw_repos: Vec<Value> = match serde_json::from_slice::<Value>(&body)? {
            Value::Array(items) => items,
            _ => return Err(anyhow!("expected JSON array of Gitea repositories")),
        };
        let page_repos: Vec<GiteaRepository> =
            raw_repos.iter().map(GiteaRepository::from_value).collect::<Result<_>>()?;
        if page_repos.is_empty() {
            break;
        }
        if !seen_page_hashes.insert(*blake3::hash(&body).as_bytes()) {
            return Err(anyhow!(
                "Gitea pagination for {} repeated a previous response at page {}",
                url,
                page
            ));
        }
        let mut new_in_page = 0usize;
        for repo in page_repos {
            if seen_repo_keys.insert((repo.id, repo.clone_url.clone())) {
                new_in_page += 1;
            }
            if !repo_filter.allows(repo.fork) {
                continue;
            }
            if should_exclude_repo(&repo, excludes) {
                continue;
            }
            if !is_allowed_gitea_clone_url(&repo.clone_url, &url) {
                warn!(
                    "Skipping Gitea repository clone URL '{}' outside configured API origin '{}'",
                    repo.clone_url, url
                );
                continue;
            }
            on_repo(&repo.clone_url, repo.id)?;
            repos.push(repo.clone_url);
        }
        if new_in_page == 0 {
            return Err(anyhow!(
                "Gitea pagination for {} yielded no new repositories at page {}",
                url,
                page
            ));
        }
        page += 1;
    }
    Ok(repos)
}

fn is_allowed_gitea_clone_url(clone_url: &str, api_url: &Url) -> bool {
    if GitUrl::from_str(clone_url).is_err() {
        return false;
    }
    let Ok(parsed) = Url::parse(clone_url) else {
        return false;
    };
    if !matches!(parsed.scheme(), "https" | "http") {
        return false;
    }
    if api_url.scheme() == "https" && parsed.scheme() != "https" {
        return false;
    }
    let (Some(clone_host), Some(api_host)) = (parsed.host_str(), api_url.host_str()) else {
        return false;
    };
    clone_host.eq_ignore_ascii_case(api_host)
        && parsed.port_or_known_default() == api_url.port_or_known_default()
}

#[allow(clippy::too_many_arguments)]
fn fetch_user_repos(
    client: &http_client::Client,
    token: Option<&str>,
    api_url: &Url,
    username: &str,
    repo_filter: RepoType,
    excludes: &git_host::ExcludeMatcher,
    progress: Option<&ProgressBar>,
    on_repo: &mut (dyn FnMut(&str, Option<u64>) -> Result<()> + Send),
) -> Result<Vec<String>> {
    let endpoint = format!("users/{}/repos", username);
    let url = api_url.join(&endpoint)?;
    fetch_paginated_repos(client, token, url, repo_filter, excludes, progress, on_repo)
}

#[allow(clippy::too_many_arguments)]
fn fetch_org_repos(
    client: &http_client::Client,
    token: Option<&str>,
    api_url: &Url,
    org: &str,
    repo_filter: RepoType,
    excludes: &git_host::ExcludeMatcher,
    progress: Option<&ProgressBar>,
    on_repo: &mut (dyn FnMut(&str, Option<u64>) -> Result<()> + Send),
) -> Result<Vec<String>> {
    let endpoint = format!("orgs/{}/repos", org);
    let url = api_url.join(&endpoint)?;
    fetch_paginated_repos(client, token, url, repo_filter, excludes, progress, on_repo)
}

fn fetch_authenticated_orgs(
    client: &http_client::Client,
    token: Option<&str>,
    api_url: &Url,
) -> Result<Vec<String>> {
    let Some(token) = token else {
        return Err(anyhow!("KF_GITEA_TOKEN must be set to enumerate all organizations"));
    };
    let url = api_url.join("user/orgs")?;
    let resp = client
        .get(url.clone())
        .header("User-Agent", GLOBAL_USER_AGENT.as_str())
        .header("Authorization", format!("token {token}"))
        .send()?;
    match resp.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => {
            warn!("Gitea endpoint {} returned 404", url);
            return Ok(Vec::new());
        }
        status => {
            return Err(anyhow!(
                "Failed to enumerate organizations from {} (status {status})",
                url
            ));
        }
    }
    let body = crate::util::read_response_bytes_limited(resp, MAX_GITEA_RESPONSE_BYTES)?;
    let raw_orgs: Vec<Value> = match serde_json::from_slice::<Value>(&body)? {
        Value::Array(items) => items,
        _ => return Err(anyhow!("expected JSON array of Gitea organizations")),
    };
    let orgs: Vec<GiteaOrganization> =
        raw_orgs.iter().map(GiteaOrganization::from_value).collect::<Result<_>>()?;
    Ok(orgs.into_iter().map(|org| org.username).collect())
}

pub fn enumerate_repo_urls(
    specifiers: &RepoSpecifiers,
    api_url: Url,
    ignore_certs: bool,
    progress: Option<&mut ProgressBar>,
) -> Result<Vec<String>> {
    enumerate_repo_urls_with_metadata(specifiers, api_url, ignore_certs, progress, &mut |_, _| {
        Ok(())
    })
}

pub(crate) fn enumerate_repo_urls_with_metadata(
    specifiers: &RepoSpecifiers,
    api_url: Url,
    ignore_certs: bool,
    mut progress: Option<&mut ProgressBar>,
    on_repo: &mut (dyn FnMut(&str, Option<u64>) -> Result<()> + Send),
) -> Result<Vec<String>> {
    // `Url::join` replaces the last path segment unless the base ends with a slash.
    let mut api_url = api_url;
    if !api_url.path().ends_with('/') {
        api_url.set_path(&format!("{}/", api_url.path()));
    }
    let excludes = build_exclude_matcher(&specifiers.exclude_repos);
    let client = http_client::Client::builder()
        .resource_timeout(Duration::from_secs(30))
        .danger_accept_invalid_certs(ignore_certs)
        .build()?;
    let token = env::var("KF_GITEA_TOKEN").ok().filter(|t| !t.is_empty());

    let mut repos = Vec::new();
    let mut seen = HashSet::new();

    for user in &specifiers.user {
        if let Some(pb) = progress.as_mut() {
            pb.set_message(format!("Enumerating Gitea user {user}"));
        }
        match fetch_user_repos(
            &client,
            token.as_deref(),
            &api_url,
            user,
            specifiers.repo_filter,
            &excludes,
            progress.as_deref(),
            on_repo,
        ) {
            Ok(mut urls) => {
                for url in urls.drain(..) {
                    if seen.insert(url.clone()) {
                        repos.push(url);
                    }
                }
            }
            Err(err) => {
                warn!("Failed to enumerate Gitea repositories for user {user}: {err}");
            }
        }
    }

    let mut organizations = specifiers.organization.clone();
    if specifiers.all_organizations {
        match fetch_authenticated_orgs(&client, token.as_deref(), &api_url) {
            Ok(mut orgs) => organizations.append(&mut orgs),
            Err(err) => warn!("Failed to enumerate Gitea organizations: {err}"),
        }
    }
    kingfisher_core::sort_dedup(&mut organizations);

    for org in organizations {
        if let Some(pb) = progress.as_mut() {
            pb.set_message(format!("Enumerating Gitea organization {org}"));
        }
        match fetch_org_repos(
            &client,
            token.as_deref(),
            &api_url,
            &org,
            specifiers.repo_filter,
            &excludes,
            progress.as_deref(),
            on_repo,
        ) {
            Ok(mut urls) => {
                for url in urls.drain(..) {
                    if seen.insert(url.clone()) {
                        repos.push(url);
                    }
                }
            }
            Err(err) => {
                warn!("Failed to enumerate Gitea repositories for organization {org}: {err}");
            }
        }
    }

    kingfisher_core::sort_dedup(&mut repos);
    Ok(repos)
}

#[allow(clippy::too_many_arguments)]
pub fn list_repositories(
    api_url: Url,
    ignore_certs: bool,
    progress_enabled: bool,
    users: &[String],
    orgs: &[String],
    all_orgs: bool,
    exclude_repos: &[String],
    repo_filter: RepoType,
) -> Result<()> {
    let mut progress = if progress_enabled {
        let style = ProgressStyle::with_template("{spinner} {msg} [{elapsed_precise}]")
            .expect("progress bar style template should compile");
        let pb = ProgressBar::new_spinner().with_style(style).with_message("Fetching repositories");
        pb.enable_steady_tick(Duration::from_millis(500));
        pb
    } else {
        ProgressBar::hidden()
    };

    let specifiers = RepoSpecifiers {
        user: users.to_vec(),
        organization: orgs.to_vec(),
        all_organizations: all_orgs,
        repo_filter,
        exclude_repos: exclude_repos.to_vec(),
    };

    let urls = enumerate_repo_urls(&specifiers, api_url, ignore_certs, Some(&mut progress))?;
    for url in urls {
        println!("{}", url);
    }
    progress.finish_and_clear();
    Ok(())
}

fn parse_repo(repo_url: &GitUrl) -> Option<(String, String, String)> {
    let url = Url::parse(repo_url.as_str()).ok()?;
    let host = url.host_str()?.to_string();
    let mut segments = url.path_segments()?;
    let owner = segments.next()?.to_string();
    let mut repo = segments.next()?.to_string();
    if let Some(stripped) = repo.strip_suffix(".git") {
        repo = stripped.to_string();
    }
    Some((host, owner, repo))
}

pub fn wiki_url(repo_url: &GitUrl) -> Option<GitUrl> {
    let (host, owner, repo) = parse_repo(repo_url)?;
    let url = format!("https://{host}/{owner}/{repo}.wiki.git");
    GitUrl::from_str(&url).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn empty_metadata_token_does_not_send_an_authorization_header() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/repos/acme/repo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": 123})))
            .expect(1)
            .mount(&server)
            .await;
        temp_env::with_vars([("KF_GITEA_TOKEN", Some(""))], || {
            let repo = format!("{}/acme/repo.git", server.uri()).parse().unwrap();
            let api = Url::parse(&format!("{}/api/v1", server.uri())).unwrap();
            assert_eq!(fetch_repository_id(&repo, &api, false).unwrap(), Some(123_u64.into()));
        });
        assert!(
            !server.received_requests().await.unwrap()[0].headers.contains_key("authorization")
        );
    }

    #[tokio::test]
    async fn enumeration_accepts_api_urls_without_a_trailing_slash() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path, query_param},
        };
        let server = MockServer::start().await;
        let mut expected = Vec::new();
        for (endpoint, name) in [("users/alice", "alice/tool"), ("orgs/acme", "acme/repo")] {
            let clone_url = format!("{}/gitea/{name}.git", server.uri());
            for (page, body) in [
                ("1", serde_json::json!([{"id": 1, "clone_url": clone_url, "full_name": name}])),
                ("2", serde_json::json!([])),
            ] {
                Mock::given(method("GET"))
                    .and(path(format!("/gitea/api/v1/{endpoint}/repos")))
                    .and(query_param("page", page))
                    .respond_with(ResponseTemplate::new(200).set_body_json(body))
                    .mount(&server)
                    .await;
            }
            expected.push(clone_url);
        }
        expected.sort();
        Mock::given(method("GET"))
            .and(path("/gitea/api/v1/user/orgs"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([{"username": "acme"}])),
            )
            .mount(&server)
            .await;
        let specifiers = RepoSpecifiers {
            user: vec!["alice".into()],
            organization: Vec::new(),
            all_organizations: true,
            repo_filter: RepoType::All,
            exclude_repos: Vec::new(),
        };
        temp_env::with_vars([("KF_GITEA_TOKEN", Some("fixture"))], || {
            for suffix in ["/gitea/api/v1/", "/gitea/api/v1"] {
                let api_url = Url::parse(&format!("{}{suffix}", server.uri())).unwrap();
                let repos = enumerate_repo_urls(&specifiers, api_url, false, None).unwrap();
                assert_eq!(repos, expected, "{suffix}");
            }
        });
    }

    #[test]
    fn parse_excluded_repo_variants() {
        assert_eq!(parse_excluded_repo("Owner/Repo").as_deref(), Some("owner/repo"));
        assert_eq!(
            parse_excluded_repo("https://gitea.example.com/Owner/Repo.git").as_deref(),
            Some("owner/repo")
        );
        assert_eq!(
            parse_excluded_repo("ssh://git@exmple.com:3000/Owner/Repo.git").as_deref(),
            Some("owner/repo")
        );
    }

    #[test]
    fn gitea_clone_url_must_match_api_origin() {
        let https_api = Url::parse("https://gitea.example.com/api/v1/").unwrap();
        assert!(is_allowed_gitea_clone_url("https://gitea.example.com/org/repo.git", &https_api));
        assert!(is_allowed_gitea_clone_url(
            "https://GITEA.EXAMPLE.COM:443/org/repo.git",
            &https_api
        ));
        assert!(!is_allowed_gitea_clone_url("http://gitea.example.com/org/repo.git", &https_api));
        assert!(!is_allowed_gitea_clone_url(
            "https://169.254.169.254/latest/meta-data",
            &https_api
        ));
        assert!(!is_allowed_gitea_clone_url(
            "https://gitea.example.com:8443/org/repo.git",
            &https_api
        ));
        assert!(!is_allowed_gitea_clone_url("ssh://git@attacker.example/org/repo.git", &https_api));
    }

    #[tokio::test]
    async fn fetch_paginated_repos_stops_on_repeated_page() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
        let server = MockServer::start().await;
        let clone_url = format!("{}/org/repo.git", server.uri());
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 1, "clone_url": clone_url, "fork": false, "full_name": "org/repo"}
            ])))
            .mount(&server)
            .await;

        let client = kingfisher_scanner::validation::http_client::Client::new();
        let url = Url::parse(&format!("{}/api/v1/orgs/org/repos", server.uri())).unwrap();
        let excludes = build_exclude_matcher(&[]);
        let err = fetch_paginated_repos(
            &client,
            None,
            url,
            RepoType::All,
            &excludes,
            None,
            &mut |_, _| Ok(()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("repeated"), "{err}");
    }
}

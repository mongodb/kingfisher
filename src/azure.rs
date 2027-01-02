use kingfisher_core::url::{Url, form_urlencoded};
use kingfisher_scanner::validation::{http_client, limits::ResourceTimeout};
use std::{
    collections::{HashMap, HashSet},
    env,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

// Use direct REST requests to select the API versions needed for repository discovery.

use crate::progress::{ProgressBar, ProgressStyle};
use anyhow::{Context, Result, anyhow};
use kingfisher_core::json_de::Obj;
use log::warn;
use percent_encoding::percent_decode_str;

use crate::{findings_store, git_host, git_url::GitUrl};

const API_VERSION: &str = "7.1-preview.1";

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
    pub organization: Vec<String>,
    pub project: Vec<String>,
    pub all_projects: bool,
    pub repo_filter: RepoType,
    pub exclude_repos: Vec<String>,
}

impl RepoSpecifiers {
    pub fn is_empty(&self) -> bool {
        self.organization.is_empty() && self.project.is_empty()
    }
}

fn encode_segment(segment: &str) -> String {
    form_urlencoded::byte_serialize(segment.as_bytes()).collect::<String>()
}

fn normalize_repo_identifier(parts: &[String]) -> Option<String> {
    if parts.len() < 3 {
        return None;
    }
    let repo = parts.last()?.trim().trim_matches('/');
    let project = parts.get(parts.len() - 2)?.trim().trim_matches('/');
    if repo.is_empty() || project.is_empty() {
        return None;
    }
    let owner_segments = &parts[..parts.len() - 2];
    let mut normalized: Vec<String> =
        owner_segments.iter().map(|s| s.trim().trim_matches('/').to_lowercase()).collect();
    normalized.retain(|s| !s.is_empty());
    normalized.push(project.to_lowercase());
    normalized.push(repo.trim_end_matches(".git").to_lowercase());
    if normalized.is_empty() { None } else { Some(normalized.join("/")) }
}

fn parse_repo_identifier_from_path(path: &str) -> Option<String> {
    let segments: Vec<String> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();

    if segments.is_empty() {
        return None;
    }

    if segments.len() == 2 {
        let org = segments.first()?.trim().trim_matches('/');
        let project = segments.last()?.trim().trim_matches('/');
        if org.is_empty() || project.is_empty() {
            return None;
        }

        let org = org.to_lowercase();
        let project_raw = project.to_string();
        if git_host::looks_like_glob(&project_raw) {
            let pattern = format!("{org}/{}/**", project_raw.to_lowercase());
            return Some(pattern);
        }

        let project_normalized = project_raw.trim_end_matches(".git").to_lowercase();
        let repo = project_normalized.clone();
        return Some(format!("{org}/{project_normalized}/{repo}"));
    }

    if segments.len() < 3 {
        return None;
    }

    // Case 1: Azure URL-style with "_git" marker: .../<project>/_git/<repo>
    if segments[segments.len().saturating_sub(2)] == "_git" {
        let mut trimmed = segments.clone();
        let repo = trimmed.pop()?; // <repo>
        trimmed.pop()?; // drop "_git"
        trimmed.push(repo); // .../<project>/<repo>
        return normalize_repo_identifier(&trimmed);
    }

    // Case 2: Simple path (and glob-friendly): .../<project>/<repo>
    // Accept as-is so things like "org/*/repo" work.
    normalize_repo_identifier(&segments)
}

fn parse_repo_identifier_from_url(remote_url: &str) -> Option<String> {
    let url = Url::parse(remote_url).ok()?;
    if let Some(path) = url.path_segments() {
        // Azure returns percent-encoded remote URLs (`My%20Project`), while exclusions are
        // usually written with the plain names, so compare decoded segments.
        let segments: Vec<String> = path
            .filter(|segment| !segment.is_empty())
            .map(|segment| percent_decode_str(segment).decode_utf8_lossy().into_owned())
            .collect();
        if segments.len() < 3 {
            return None;
        }
        let mut trimmed = segments.clone();
        let repo = trimmed.pop()?;
        let marker = trimmed.pop()?;
        if marker != "_git" {
            return None;
        }
        trimmed.push(repo);
        normalize_repo_identifier(&trimmed)
    } else {
        None
    }
}

fn parse_excluded_repo(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(name) = parse_repo_identifier_from_url(trimmed) {
        return Some(name);
    }

    if let Some(idx) = trimmed.rfind(':')
        && let Some(name) = parse_repo_identifier_from_path(&trimmed[idx + 1..])
    {
        return Some(name);
    }

    parse_repo_identifier_from_path(trimmed)
}

fn build_exclude_matcher(exclude_repos: &[String]) -> git_host::ExcludeMatcher {
    git_host::build_exclude_matcher(
        exclude_repos,
        |raw| parse_excluded_repo(raw).map(|name| name.to_lowercase()),
        "Azure",
    )
}

fn should_exclude_repo(repo_url: &str, excludes: &git_host::ExcludeMatcher) -> bool {
    git_host::should_exclude_repo(repo_url, excludes, parse_repo_identifier_from_url)
}

#[derive(Debug, Default)]
struct AzureRepository {
    id: Option<String>,
    remote_url: Option<String>,
    web_url: Option<String>,
    is_fork: bool,
    project: AzureProjectRef,
}

impl AzureRepository {
    fn from_value(v: serde_json::Value) -> Result<Self> {
        let mut obj = Obj::from_value(v)?;
        let project = match obj.opt_obj("project")? {
            Some(mut p) => AzureProjectRef { name: p.opt_str("name")? },
            None => AzureProjectRef::default(),
        };
        Ok(Self {
            id: obj.opt_str("id")?,
            remote_url: obj.opt_str("remoteUrl")?,
            web_url: obj.opt_str("webUrl")?,
            is_fork: obj.bool_or_default("isFork")?,
            project,
        })
    }
}

#[derive(Debug, Default)]
struct AzureProjectRef {
    name: Option<String>,
}

struct AzureAuth {
    username: Option<String>,
    token: Option<String>,
}

impl AzureAuth {
    fn from_environment() -> Self {
        let token = env::var("KF_AZURE_TOKEN").or_else(|_| env::var("KF_AZURE_PAT")).ok();
        let username = env::var("KF_AZURE_USERNAME").ok();
        Self { username, token }
    }

    fn apply(&self, request: http_client::RequestBuilder) -> http_client::RequestBuilder {
        if let Some(token) = &self.token {
            let username = self.username.as_deref().unwrap_or("pat");
            request.basic_auth(username, Some(token))
        } else {
            request
        }
    }
}

fn repository_id_lookup_url(repo_url: &GitUrl, base_url: &Url) -> Result<Option<Url>> {
    let Some(path) = git_host::repository_path(repo_url, base_url, "dev.azure.com", "") else {
        return Ok(None);
    };
    let Some((scope, repo)) = path.rsplit_once("/_git/") else {
        return Ok(None);
    };
    if scope.is_empty() || repo.contains('/') {
        return Ok(None);
    }
    let mut base = base_url.clone();
    base.set_path(&format!("{}/", base.path().trim_end_matches('/')));
    // A scope's first segment may contain a colon. Keep it a path reference,
    // never a scheme that could send the configured credentials to another origin.
    let url =
        base.join(&format!("./{scope}/_apis/git/repositories/{repo}?api-version={API_VERSION}"))?;
    Ok(Some(url))
}

pub(crate) fn fetch_repository_id(
    repo_url: &GitUrl,
    base_url: &Url,
    ignore_certs: bool,
) -> Result<Option<git_host::RepositoryId>> {
    let Some(url) = repository_id_lookup_url(repo_url, base_url)? else {
        return Ok(None);
    };
    let client = git_host::repository_metadata_client(ignore_certs)?;
    let request = AzureAuth::from_environment().apply(client.get(url));
    git_host::repository_id_response(request, "id")
}

fn sanitize_remote_url(raw: &str) -> Option<String> {
    let mut url = Url::parse(raw).ok()?;
    if !url.username().is_empty() {
        url.set_username("").ok()?;
    }
    if url.password().is_some() {
        url.set_password(None).ok()?;
    }
    Some(url.to_string())
}

fn fetch_repositories_for_org(
    client: &http_client::Client,
    base_url: &Url,
    organization: &str,
    auth: &AzureAuth,
) -> Result<Vec<AzureRepository>> {
    let base = base_url.as_str().trim_end_matches('/');
    let encoded_org = encode_segment(organization);
    let url = format!("{base}/{encoded_org}/_apis/git/repositories?api-version={API_VERSION}");
    let request = auth.apply(client.get(&url));
    let response = request.send()?;
    let status = response.status();
    let headers = response.headers().clone();

    if !status.is_success() {
        let body =
            crate::util::read_response_text_prefix(response, crate::util::ERROR_BODY_MAX_BYTES)
                .trim()
                .to_string();
        let auth_hint = if matches!(
            status,
            http_client::StatusCode::UNAUTHORIZED | http_client::StatusCode::FORBIDDEN
        ) {
            if auth.token.is_some() {
                "Verify that the Azure token or PAT has access to the requested organization and has not expired."
            } else {
                "Set KF_AZURE_TOKEN or KF_AZURE_PAT with an Azure DevOps Personal Access Token that can read repositories."
            }
        } else {
            ""
        };

        let mut message = format!(
            "Azure Repos API request failed for organization '{organization}' ({status}): {body}"
        );
        if !auth_hint.is_empty() {
            message.push_str(&format!("\n{auth_hint}"));
        }
        return Err(anyhow!(message));
    }

    let is_json = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false);

    if !is_json {
        let body =
            crate::util::read_response_text_prefix(response, crate::util::ERROR_BODY_MAX_BYTES);
        return Err(anyhow!(
            "Azure Repos API response for organization '{organization}' did not include JSON: {body}"
        ));
    }

    let body_bytes = crate::util::read_response_bytes_limited(
        response,
        crate::util::DEFAULT_API_RESPONSE_MAX_BYTES,
    )
    .with_context(|| {
        format!("Azure Repos API response for organization '{organization}' exceeded size limit")
    })?;
    let mut payload = Obj::from_slice(&body_bytes)?;
    payload.req_array("value")?.into_iter().map(AzureRepository::from_value).collect()
}

fn parse_project_specifiers(projects: &[String]) -> HashMap<String, HashSet<String>> {
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    for raw in projects {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('/').filter(|segment| !segment.is_empty()).collect();
        if parts.len() < 2 {
            warn!(
                "Ignoring Azure project specifier '{raw}' (expected format ORGANIZATION/PROJECT)"
            );
            continue;
        }
        let project = parts.last().unwrap().to_lowercase();
        let organization = parts[..parts.len() - 1].join("/").to_lowercase();
        map.entry(organization).or_default().insert(project);
    }
    map
}

fn canonicalize_organizations(spec: &RepoSpecifiers) -> HashMap<String, String> {
    let mut org_lookup: HashMap<String, String> = HashMap::new();
    for org in &spec.organization {
        let key = org.to_lowercase();
        org_lookup.entry(key).or_insert_with(|| org.clone());
    }
    let project_map = parse_project_specifiers(&spec.project);
    for (org_lower, _projects) in project_map {
        org_lookup.entry(org_lower.clone()).or_insert(org_lower);
    }
    org_lookup
}

pub fn enumerate_repo_urls(
    repo_specifiers: &RepoSpecifiers,
    base_url: Url,
    ignore_certs: bool,
    progress: Option<&mut ProgressBar>,
) -> Result<Vec<String>> {
    enumerate_repo_urls_with_metadata(
        repo_specifiers,
        base_url,
        ignore_certs,
        progress,
        &mut |_, _| Ok(()),
    )
}

pub(crate) fn enumerate_repo_urls_with_metadata(
    repo_specifiers: &RepoSpecifiers,
    base_url: Url,
    ignore_certs: bool,
    mut progress: Option<&mut ProgressBar>,
    on_repo: &mut (dyn FnMut(&str, Option<String>) -> Result<()> + Send),
) -> Result<Vec<String>> {
    let auth = AzureAuth::from_environment();
    let client = http_client::Client::builder()
        .danger_accept_invalid_certs(ignore_certs)
        .resource_timeout(Duration::from_secs(30))
        .build()?;

    let exclude_matcher = build_exclude_matcher(&repo_specifiers.exclude_repos);
    let project_filters = parse_project_specifiers(&repo_specifiers.project);
    let has_project_filters = !project_filters.is_empty();

    let org_lookup = canonicalize_organizations(repo_specifiers);
    if org_lookup.is_empty() {
        return Ok(Vec::new());
    }

    let mut organizations: Vec<String> = org_lookup.values().cloned().collect();
    kingfisher_core::sort_dedup(&mut organizations);

    let mut repo_urls = Vec::new();

    for org in organizations {
        if let Some(pb) = &mut progress {
            pb.set_message(format!("Fetching Azure repositories for {org}..."));
        }
        let repos =
            fetch_repositories_for_org(&client, &base_url, &org, &auth).with_context(|| {
                format!("Failed to fetch repositories for Azure organization '{org}'")
            })?;

        let org_key = org.to_lowercase();
        let project_filter = project_filters.get(&org_key);

        for repo in repos {
            if !repo_specifiers.repo_filter.allows(repo.is_fork) {
                continue;
            }

            let project_name = repo
                .project
                .name
                .as_deref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("");

            if !repo_specifiers.all_projects {
                if let Some(filters) = project_filter {
                    if project_name.is_empty() || !filters.contains(&project_name.to_lowercase()) {
                        continue;
                    }
                } else if has_project_filters
                    && !repo_specifiers
                        .organization
                        .iter()
                        .any(|candidate| candidate.eq_ignore_ascii_case(&org))
                {
                    // Organization derived solely from project filters without an explicit match
                    continue;
                }
            }

            let remote = repo
                .remote_url
                .as_deref()
                .or(repo.web_url.as_deref())
                .ok_or_else(|| anyhow!("Missing remote URL for Azure repository"))?;
            let sanitized = match sanitize_remote_url(remote) {
                Some(url) => url,
                None => {
                    warn!("Skipping Azure repository with unparsable URL: {remote}");
                    continue;
                }
            };
            if should_exclude_repo(&sanitized, &exclude_matcher) {
                continue;
            }
            on_repo(&sanitized, repo.id.filter(|id| !id.is_empty()))?;
            repo_urls.push(sanitized);
        }
    }

    kingfisher_core::sort_dedup(&mut repo_urls);
    Ok(repo_urls)
}

#[allow(clippy::too_many_arguments)]
pub fn list_repositories(
    base_url: Url,
    ignore_certs: bool,
    progress_enabled: bool,
    organizations: &[String],
    projects: &[String],
    all_projects: bool,
    exclude_repos: &[String],
    repo_filter: RepoType,
) -> Result<()> {
    let repo_specifiers = RepoSpecifiers {
        organization: organizations.to_vec(),
        project: projects.to_vec(),
        all_projects,
        repo_filter,
        exclude_repos: exclude_repos.to_vec(),
    };

    if repo_specifiers.is_empty() {
        anyhow::bail!("Provide at least one --organization or --project to enumerate Azure Repos");
    }

    let mut progress = if progress_enabled {
        let style = ProgressStyle::with_template("{spinner} {msg} [{elapsed_precise}]")
            .expect("progress bar style template should compile");
        let pb = ProgressBar::new_spinner()
            .with_style(style)
            .with_message("Fetching Azure repositories");
        pb.enable_steady_tick(Duration::from_millis(500));
        pb
    } else {
        ProgressBar::hidden()
    };

    let repo_urls =
        enumerate_repo_urls(&repo_specifiers, base_url, ignore_certs, Some(&mut progress))?;

    for url in repo_urls {
        println!("{}", url);
    }

    Ok(())
}

fn parse_repo(repo_url: &GitUrl) -> Option<Url> {
    Url::parse(repo_url.as_str()).ok()
}

pub fn wiki_url(repo_url: &GitUrl) -> Option<GitUrl> {
    let url = parse_repo(repo_url)?;
    let mut segments: Vec<String> = url
        .path_segments()
        .map(|segments| segments.filter(|s| !s.is_empty()).map(|s| s.to_string()).collect())
        .unwrap_or_default();
    if segments.len() < 3 {
        return None;
    }
    let mut repo_name = segments.pop()?;
    if repo_name.ends_with(".wiki") {
        return None;
    }
    let marker = segments.pop()?;
    if marker != "_git" {
        return None;
    }
    repo_name.push_str(".wiki");
    segments.push("_git".to_string());
    segments.push(repo_name);
    let mut new_url = url.clone();
    {
        let mut path_segments = new_url.path_segments_mut().ok()?;
        path_segments.clear();
        for segment in segments {
            path_segments.push(&segment);
        }
    }
    GitUrl::try_from(new_url).ok()
}

pub fn fetch_repo_items(
    _repo_url: &GitUrl,
    _ignore_certs: bool,
    _output_root: &Path,
    _datastore: &Arc<Mutex<findings_store::FindingsStore>>,
) -> Result<Vec<PathBuf>> {
    // Azure DevOps artifact fetching is not implemented; this provider returns no
    // additional directories for the shared artifact pipeline.
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn repository_metadata_keeps_scheme_like_scopes_on_the_configured_origin() {
        for (base, scope) in [
            ("https://dev.azure.com/", "http:attacker.invalid/project"),
            ("https://dev.azure.com/", "https:attacker.invalid/project"),
            ("https://ado.example/collection/", "http:attacker.invalid/project"),
            ("http://ado.example:8080/collection/", "https:attacker.invalid/project"),
        ] {
            let base = Url::parse(base).unwrap();
            let repo = format!("{base}{scope}/_git/repo.git").parse().unwrap();
            let url = repository_id_lookup_url(&repo, &base).unwrap().unwrap();
            assert_eq!(url.origin(), base.origin(), "{repo}");
            assert_eq!(url.path(), format!("{}{scope}/_apis/git/repositories/repo", base.path()));
            assert_eq!(url.query(), Some(format!("api-version={API_VERSION}").as_str()));
        }
    }

    #[tokio::test]
    async fn repository_metadata_preserves_encoded_project_and_repository_names() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"id":"repo-id"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let repo =
            format!("{}/org/proj%25%23%3F/_git/repo%25%23%3F.git", server.uri()).parse().unwrap();
        let api = Url::parse(&server.uri()).unwrap();
        assert_eq!(
            fetch_repository_id(&repo, &api, false).unwrap(),
            Some("repo-id".to_owned().into())
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            requests[0].url.path(),
            "/org/proj%25%23%3F/_apis/git/repositories/repo%25%23%3F"
        );
        assert_eq!(requests[0].url.query(), Some(format!("api-version={API_VERSION}").as_str()));
    }

    #[test]
    fn sanitize_remote_url_strips_username() {
        let raw = "https://example@dev.azure.com/example/project/_git/repo";
        let sanitized = sanitize_remote_url(raw).expect("sanitize");
        assert_eq!(sanitized, "https://dev.azure.com/example/project/_git/repo");
    }

    #[test]
    fn parse_repo_identifier_from_url_handles_basic_path() {
        let remote = "https://dev.azure.com/org/project/_git/repo";
        let ident = parse_repo_identifier_from_url(remote).expect("identifier");
        assert_eq!(ident, "org/project/repo");
    }

    #[test]
    fn parse_repo_identifier_from_url_handles_nested_org() {
        let remote = "https://ado.example.com/collection/team/project/_git/repo";
        let ident = parse_repo_identifier_from_url(remote).expect("identifier");
        assert_eq!(ident, "collection/team/project/repo");
    }

    #[test]
    fn parse_excluded_repo_accepts_url() {
        let raw = "https://dev.azure.com/org/project/_git/repo";
        let ident = parse_excluded_repo(raw).expect("identifier");
        assert_eq!(ident, "org/project/repo");
    }

    #[test]
    fn parse_excluded_repo_accepts_path() {
        let raw = "org/project/repo";
        let ident = parse_excluded_repo(raw).expect("identifier");
        assert_eq!(ident, "org/project/repo");
    }

    #[test]
    fn parse_excluded_repo_allows_project_alias() {
        let raw = "Org/Project";
        let ident = parse_excluded_repo(raw).expect("identifier");
        assert_eq!(ident, "org/project/project");
    }

    #[test]
    fn parse_excluded_repo_allows_project_glob() {
        let raw = "org/*";
        let ident = parse_excluded_repo(raw).expect("identifier");
        assert_eq!(ident, "org/*/**");
    }

    #[test]
    fn exclude_matcher_matches_glob() {
        let matcher = build_exclude_matcher(&["org/*/repo".to_string()]);
        assert!(should_exclude_repo("https://dev.azure.com/org/project/_git/repo", &matcher));
    }

    #[test]
    fn exclude_matcher_matches_project_alias() {
        let matcher = build_exclude_matcher(&["org/project".to_string()]);
        assert!(should_exclude_repo("https://dev.azure.com/org/project/_git/project", &matcher));
    }

    #[test]
    fn exclude_matcher_matches_project_glob() {
        let matcher = build_exclude_matcher(&["org/*".to_string()]);
        assert!(should_exclude_repo("https://dev.azure.com/org/project/_git/repo", &matcher));
    }

    #[test]
    fn exclude_matcher_is_case_insensitive_for_exact_matches() {
        let matcher = build_exclude_matcher(&["Org/Project/Repo".to_string()]);
        assert!(should_exclude_repo("https://dev.azure.com/org/project/_git/repo", &matcher));
    }

    #[test]
    fn exclude_matcher_is_case_insensitive_for_globs() {
        let matcher = build_exclude_matcher(&["ORG/*".to_string()]);
        assert!(should_exclude_repo("https://dev.azure.com/org/project/_git/repo", &matcher));
    }

    #[test]
    fn exclude_matcher_matches_percent_encoded_remote_urls() {
        let url = "https://dev.azure.com/org/My%20Project/_git/My%20Repo";
        let matcher = build_exclude_matcher(&["org/My Project/My Repo".to_string()]);
        assert!(should_exclude_repo(url, &matcher));
        let matcher = build_exclude_matcher(&["org/My Project/*".to_string()]);
        assert!(should_exclude_repo(url, &matcher));
        let matcher = build_exclude_matcher(&[url.to_string()]);
        assert!(should_exclude_repo(url, &matcher));
    }

    #[test]
    fn wiki_url_appends_suffix() {
        let url = GitUrl::from_str("https://dev.azure.com/org/project/_git/repo").unwrap();
        let wiki = wiki_url(&url).expect("wiki url");
        assert_eq!(wiki.as_str(), "https://dev.azure.com/org/project/_git/repo.wiki");
    }
}

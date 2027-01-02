use kingfisher_scanner::validation::limits::ResourceTimeout;
use std::{
    collections::HashSet,
    env, fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::progress::{ProgressBar, ProgressStyle};
use anyhow::{Context, Result, anyhow};
use http::StatusCode;
use kingfisher_core::url::{Url, form_urlencoded};
use kingfisher_scanner::validation::http_client;
use log::{info, warn};
use serde_json::Value;

use crate::{findings_store, git_host, git_url::GitUrl, validation::GLOBAL_USER_AGENT};
use std::str::FromStr;

struct SimpleProject {
    id: Option<u64>,
    http_url_to_repo: String,
}

struct GitLabContributor {
    name: String,
    email: Option<String>,
}

struct GitLabUser {
    id: u64,
    name: String,
    email: Option<String>,
}

fn parse_simple_projects(v: &Value) -> Result<Vec<SimpleProject>> {
    let arr = v.as_array().ok_or_else(|| anyhow!("expected JSON array of GitLab projects"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(SimpleProject {
            id: crate::util::json_val::u64_opt(item, "id"),
            http_url_to_repo: crate::util::json_val::str_req(item, "http_url_to_repo")?,
        });
    }
    Ok(out)
}

fn parse_id_list(v: &Value) -> Result<Vec<u64>> {
    let arr = v.as_array().ok_or_else(|| anyhow!("expected JSON array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(
            crate::util::json_val::u64_opt(item, "id")
                .ok_or_else(|| anyhow!("missing integer field `id`"))?,
        );
    }
    Ok(out)
}

/// Repository filter types for GitLab
#[derive(Debug, Clone)]
pub enum RepoType {
    All,
    Owner,
    Member,
}

/// A struct to hold GitLab repository query specifications
#[derive(Debug, Clone)]
pub struct RepoSpecifiers {
    pub user: Vec<String>,
    pub include_snippets: bool,
    pub group: Vec<String>,
    pub all_groups: bool,
    pub include_subgroups: bool,
    pub repo_filter: RepoType,
    pub exclude_repos: Vec<String>,
}

impl RepoSpecifiers {
    pub fn is_empty(&self) -> bool {
        self.user.is_empty() && self.group.is_empty() && !self.all_groups
    }
}

fn normalize_project_path(path: &str) -> Option<String> {
    let trimmed = path.trim().trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let without_git = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let segments: Vec<&str> = without_git.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return None;
    }
    Some(segments.join("/").to_lowercase())
}

fn parse_project_path_from_url(repo_url: &str) -> Option<String> {
    let url = Url::parse(repo_url).ok()?;
    normalize_project_path(url.path())
}

fn parse_project_path(raw: &str) -> Option<String> {
    normalize_project_path(raw)
}

fn parse_excluded_project(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(name) = parse_project_path_from_url(trimmed) {
        return Some(name);
    }

    if let Some(idx) = trimmed.rfind(':')
        && let Some(name) = parse_project_path(&trimmed[idx + 1..])
    {
        return Some(name);
    }

    parse_project_path(trimmed)
}

fn build_exclude_matcher(exclude_repos: &[String]) -> git_host::ExcludeMatcher {
    git_host::build_exclude_matcher(exclude_repos, parse_excluded_project, "GitLab")
}

fn should_exclude_repo(clone_url: &str, excludes: &git_host::ExcludeMatcher) -> bool {
    git_host::should_exclude_repo(clone_url, excludes, parse_project_path_from_url)
}

fn create_gitlab_http_client(ignore_certs: bool) -> Result<http_client::Client> {
    let mut builder = http_client::Client::builder()
        .resource_timeout(Duration::from_secs(30))
        .redirect(http_client::redirect::Policy::none())
        .user_agent(GLOBAL_USER_AGENT.as_str());
    if ignore_certs {
        builder = builder.danger_accept_invalid_certs(true);
    }
    builder.build().context("Failed to build GitLab HTTP client")
}

fn normalize_api_base(api_url: &Url) -> Url {
    let mut base = api_url.clone();
    if !base.path().ends_with('/') {
        let path = format!("{}/", base.path());
        base.set_path(&path);
    }
    base
}

fn gitlab_api_url(api_base: &Url, endpoint: &str) -> Result<Url> {
    api_base.join(endpoint).with_context(|| format!("Failed to build GitLab URL for {endpoint}"))
}

fn gitlab_private_token() -> Option<String> {
    env::var("KF_GITLAB_TOKEN").ok().filter(|token| !token.is_empty())
}

pub(crate) fn fetch_repository_id(
    repo_url: &GitUrl,
    api_url: &Url,
    ignore_certs: bool,
) -> Result<Option<git_host::RepositoryId>> {
    let Some(path) = git_host::repository_path(repo_url, api_url, "gitlab.com", "/api/v4") else {
        return Ok(None);
    };
    let segments = path
        .split('/')
        .map(|part| percent_encoding::percent_decode_str(part).decode_utf8())
        .collect::<std::result::Result<Vec<_>, _>>();
    let Ok(segments) = segments else { return Ok(None) };
    if segments.len() < 2
        || segments.iter().any(|part| {
            part.is_empty()
                || matches!(part.as_ref(), "." | ".." | "-")
                || part.contains(['/', '\\'])
        })
    {
        // Decoding an escaped slash must not turn one clone-path component
        // into another project's namespace. Ambiguous paths get no optional ID.
        return Ok(None);
    }
    let path = segments.join("/");
    let encoded = percent_encoding::utf8_percent_encode(&path, percent_encoding::NON_ALPHANUMERIC);
    let base = normalize_api_base(api_url);
    let endpoint = if api_url.path().trim_end_matches('/').ends_with("/api/v4") {
        format!("projects/{encoded}")
    } else {
        format!("api/v4/projects/{encoded}")
    };
    let url = base.join(&endpoint)?;
    let client = git_host::repository_metadata_client(ignore_certs)?;
    let mut request = client.get(url);
    if let Some(token) = gitlab_private_token() {
        request = request.header("PRIVATE-TOKEN", token);
    }
    git_host::repository_id_response(request, "id")
}

fn send_gitlab_json(
    client: &http_client::Client,
    token: Option<&str>,
    request_url: Url,
) -> Result<Value> {
    let mut request = client.get(request_url.clone());
    if let Some(token) = token {
        request = request.header("PRIVATE-TOKEN", token);
    }
    let response = request.send()?;
    if !response.status().is_success() {
        warn_on_rate_limit("GitLab", response.status(), "calling API");
        anyhow::bail!("GitLab API request to {request_url} failed with HTTP {}", response.status());
    }
    crate::util::json_val::parse_slice(&crate::util::read_response_bytes(response)?)
}

fn fetch_paged_projects(
    client: &http_client::Client,
    token: Option<&str>,
    base_url: Url,
    extra_query: &[(&str, String)],
    excludes: &git_host::ExcludeMatcher,
    on_repo: &mut (dyn FnMut(&str, Option<u64>) -> Result<()> + Send),
) -> Result<Vec<SimpleProject>> {
    let mut page = 1u32;
    let mut projects = Vec::new();

    loop {
        let mut request_url = base_url.clone();
        {
            let mut query = request_url.query_pairs_mut();
            query.append_pair("per_page", "100").append_pair("page", &page.to_string());
            for (key, value) in extra_query {
                query.append_pair(key, value);
            }
        }

        let page_projects = parse_simple_projects(&send_gitlab_json(client, token, request_url)?)?;
        if page_projects.is_empty() {
            break;
        }

        for project in page_projects {
            if should_exclude_repo(&project.http_url_to_repo, excludes) {
                continue;
            }
            on_repo(&project.http_url_to_repo, project.id)?;
            projects.push(project);
        }

        page += 1;
    }

    Ok(projects)
}

// GraphQL can scope snippets to an author or project; REST has no author filter.
enum SnippetScope {
    User(u64),
    Project(u64),
}

impl std::fmt::Display for SnippetScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User(id) => write!(f, "user {id}"),
            Self::Project(id) => write!(f, "project {id}"),
        }
    }
}

fn fetch_snippet_urls(
    client: &http_client::Client,
    token: Option<&str>,
    api_base: &Url,
    scope: SnippetScope,
    on_repo: &mut (dyn FnMut(&str) -> Result<()> + Send),
) -> Result<Vec<String>> {
    const QUERY: &str = r#"
        query KingfisherSnippets($authorId: UserID, $projectId: ProjectID, $type: TypeEnum!, $after: String) {
            snippets(authorId: $authorId, projectId: $projectId, type: $type, first: 100, after: $after) {
                nodes { httpUrlToRepo }
                pageInfo { hasNextPage endCursor }
            }
        }
    "#;
    let (author_id, project_id, snippet_type) = match scope {
        SnippetScope::User(id) => (Some(format!("gid://gitlab/User/{id}")), None, "personal"),
        SnippetScope::Project(id) => (None, Some(format!("gid://gitlab/Project/{id}")), "project"),
    };
    let url = gitlab_api_url(api_base, "api/graphql")?;
    let mut after: Option<String> = None;
    let mut seen_cursors = HashSet::new();
    let mut urls = Vec::new();
    loop {
        let mut request = client.post(url.clone()).json(&serde_json::json!({
            "query": QUERY,
            "variables": {"authorId": author_id, "projectId": project_id, "type": snippet_type, "after": after}
        }));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request
            .send()
            .with_context(|| format!("Failed to list GitLab snippets for {scope}"))?;
        warn_on_rate_limit("GitLab", response.status(), &format!("listing snippets for {scope}"));
        let response = response
            .error_for_status()
            .with_context(|| format!("Failed to list GitLab snippets for {scope}"))?;
        let response = crate::util::json_val::parse_slice(
            &crate::util::read_response_bytes(response)
                .with_context(|| format!("Invalid GitLab snippets response for {scope}"))?,
        )
        .with_context(|| format!("Invalid GitLab snippets response for {scope}"))?;
        let errors = crate::util::json_val::arr(&response, "errors");
        if !errors.is_empty() {
            let messages = errors
                .iter()
                .filter_map(|e| crate::util::json_val::str_opt(e, "message"))
                .collect::<Vec<_>>()
                .join("; ");
            anyhow::bail!("Failed to list GitLab snippets for {scope}: {messages}");
        }
        let snippets = response
            .get("data")
            .and_then(|d| d.get("snippets"))
            .filter(|v| v.is_object())
            .with_context(|| format!("GitLab snippets response is missing data for {scope}"))?;
        for node in crate::util::json_val::arr(snippets, "nodes") {
            if node.is_null() {
                continue;
            }
            if let Some(url) =
                crate::util::json_val::str_opt(node, "httpUrlToRepo").filter(|u| !u.is_empty())
            {
                on_repo(&url)?;
                urls.push(url);
            } else {
                warn!("Skipping GitLab snippet without a Git clone URL for {scope}");
            }
        }
        let page_info = snippets
            .get("pageInfo")
            .ok_or_else(|| anyhow!("missing field `pageInfo`"))
            .with_context(|| format!("Invalid GitLab snippets response for {scope}"))?;
        if !crate::util::json_val::bool_opt(page_info, "hasNextPage").unwrap_or(false) {
            break;
        }
        let cursor = crate::util::json_val::str_opt(page_info, "endCursor")
            .filter(|c| !c.is_empty())
            .with_context(|| {
                format!("GitLab snippets pagination is missing a cursor for {scope}")
            })?;
        if !seen_cursors.insert(cursor.clone()) {
            anyhow::bail!("GitLab snippets pagination repeated a cursor for {scope}");
        }
        after = Some(cursor);
    }
    Ok(urls)
}

pub fn enumerate_repo_urls(
    repo_specifiers: &RepoSpecifiers,
    gitlab_url: Url,
    ignore_certs: bool,
    progress: Option<ProgressBar>,
) -> Result<Vec<String>> {
    enumerate_repo_urls_streaming(repo_specifiers, gitlab_url, ignore_certs, progress, &mut |_| {
        Ok(())
    })
}

/// Emit repositories as API pages arrive, before discovery of subsequent sources.
pub fn enumerate_repo_urls_streaming(
    repo_specifiers: &RepoSpecifiers,
    gitlab_url: Url,
    ignore_certs: bool,
    progress: Option<ProgressBar>,
    on_repo: &mut (dyn FnMut(&str) -> Result<()> + Send),
) -> Result<Vec<String>> {
    enumerate_repo_urls_with_metadata(
        repo_specifiers,
        gitlab_url,
        ignore_certs,
        progress,
        &mut |url, _| on_repo(url),
    )
}

pub(crate) fn enumerate_repo_urls_with_metadata(
    repo_specifiers: &RepoSpecifiers,
    gitlab_url: Url,
    ignore_certs: bool,
    progress: Option<ProgressBar>,
    on_repo: &mut (dyn FnMut(&str, Option<u64>) -> Result<()> + Send),
) -> Result<Vec<String>> {
    let client = create_gitlab_http_client(ignore_certs)?;
    let token = gitlab_private_token();
    let api_base = normalize_api_base(&gitlab_url);
    let exclude_set = build_exclude_matcher(&repo_specifiers.exclude_repos);
    let mut repo_urls = Vec::new();
    let mut projects = Vec::new();

    for username in &repo_specifiers.user {
        let mut users_url = gitlab_api_url(&api_base, "api/v4/users")?;
        users_url.query_pairs_mut().append_pair("username", username);
        let hits = parse_id_list(&send_gitlab_json(&client, token.as_deref(), users_url)?)?;
        let user_id =
            hits.into_iter().next().context(format!("GitLab user `{}` not found", username))?;

        let projects_url =
            gitlab_api_url(&api_base, &format!("api/v4/users/{}/projects", user_id))?;
        let mut query = Vec::new();
        match repo_specifiers.repo_filter {
            RepoType::Owner => query.push(("owned", "true".to_string())),
            RepoType::Member => query.push(("membership", "true".to_string())),
            RepoType::All => {}
        }
        projects.extend(fetch_paged_projects(
            &client,
            token.as_deref(),
            projects_url,
            &query,
            &exclude_set,
            on_repo,
        )?);

        if repo_specifiers.include_snippets {
            let snippets = fetch_snippet_urls(
                &client,
                token.as_deref(),
                &api_base,
                SnippetScope::User(user_id),
                &mut |url| on_repo(url, None),
            )?;
            repo_urls.extend(snippets);
        }

        if let Some(pb) = progress.as_ref() {
            pb.inc(1);
        }
    }

    enum GroupTarget<'a> {
        Id(u64),
        Name(&'a str),
    }
    let groups = if repo_specifiers.all_groups {
        let mut page = 1u32;
        let mut groups = Vec::new();
        loop {
            let mut groups_url = gitlab_api_url(&api_base, "api/v4/groups")?;
            groups_url
                .query_pairs_mut()
                .append_pair("all_available", "true")
                .append_pair("per_page", "100")
                .append_pair("page", &page.to_string());
            let page_groups =
                parse_id_list(&send_gitlab_json(&client, token.as_deref(), groups_url)?)?;
            if page_groups.is_empty() {
                break;
            }
            groups.extend(page_groups.into_iter().map(GroupTarget::Id));
            page += 1;
        }
        groups
    } else {
        repo_specifiers.group.iter().map(|name| GroupTarget::Name(name)).collect()
    };

    // Resolve explicitly named groups just before their projects, so a large
    // group list does not delay the first clone.
    for group in groups {
        let group_id = match group {
            GroupTarget::Id(id) => id,
            GroupTarget::Name(name) => {
                let encoded = form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>();
                let group_url = gitlab_api_url(&api_base, &format!("api/v4/groups/{encoded}"))?;
                let v = send_gitlab_json(&client, token.as_deref(), group_url)?;
                crate::util::json_val::u64_opt(&v, "id")
                    .ok_or_else(|| anyhow!("missing integer field `id`"))?
            }
        };
        let projects_url =
            gitlab_api_url(&api_base, &format!("api/v4/groups/{group_id}/projects"))?;
        let mut query = Vec::new();
        if matches!(repo_specifiers.repo_filter, RepoType::Owner) {
            query.push(("owned", "true".to_string()));
        }
        if repo_specifiers.include_subgroups {
            query.push(("include_subgroups", "true".to_string()));
        }

        projects.extend(fetch_paged_projects(
            &client,
            token.as_deref(),
            projects_url,
            &query,
            &exclude_set,
            on_repo,
        )?);

        if let Some(pb) = progress.as_ref() {
            pb.inc(1);
        }
    }

    let mut seen_projects = HashSet::new();
    for project in projects {
        if !seen_projects.insert(project.http_url_to_repo.clone()) {
            continue;
        }
        if repo_specifiers.include_snippets {
            if let Some(id) = project.id {
                let snippets = fetch_snippet_urls(
                    &client,
                    token.as_deref(),
                    &api_base,
                    SnippetScope::Project(id),
                    &mut |url| on_repo(url, None),
                )?;
                repo_urls.extend(snippets);
            } else {
                warn!(
                    "Skipping snippet enumeration for GitLab project without an ID: {}",
                    project.http_url_to_repo
                );
            }
        }
        repo_urls.push(project.http_url_to_repo);
    }
    kingfisher_core::sort_dedup(&mut repo_urls);
    Ok(repo_urls)
}

pub fn enumerate_contributor_repo_urls(
    repo_url: &GitUrl,
    gitlab_url: &Url,
    ignore_certs: bool,
    exclude_repos: &[String],
    repo_clone_limit: Option<usize>,
    progress_enabled: bool,
) -> Result<Vec<String>> {
    enumerate_contributor_repo_urls_with_metadata(
        repo_url,
        gitlab_url,
        ignore_certs,
        exclude_repos,
        repo_clone_limit,
        progress_enabled,
        &mut |_, _| Ok(()),
    )
}

pub(crate) fn enumerate_contributor_repo_urls_with_metadata(
    repo_url: &GitUrl,
    gitlab_url: &Url,
    ignore_certs: bool,
    exclude_repos: &[String],
    repo_clone_limit: Option<usize>,
    progress_enabled: bool,
    on_repo: &mut (dyn FnMut(&str, Option<u64>) -> Result<()> + Send),
) -> Result<Vec<String>> {
    let (_, path) = parse_repo(repo_url).context("invalid GitLab repo URL")?;
    let encoded = form_urlencoded::byte_serialize(path.as_bytes()).collect::<String>();
    let exclude_set = build_exclude_matcher(exclude_repos);
    let client = create_gitlab_http_client(ignore_certs)?;
    let token = gitlab_private_token();
    let api_base = normalize_api_base(gitlab_url);

    let project_url = api_base
        .join(&format!("api/v4/projects/{encoded}"))
        .context("Failed to build GitLab project URL")?;
    let mut project_req = client.get(project_url);
    if let Some(token) = token.as_ref() {
        project_req = project_req.header("PRIVATE-TOKEN", token);
    }
    let project_resp = project_req.send()?;
    if !project_resp.status().is_success() {
        warn_on_rate_limit("GitLab", project_resp.status(), "fetching project metadata");
        return Ok(Vec::new());
    }
    let project =
        crate::util::json_val::parse_slice(&crate::util::read_response_bytes(project_resp)?)?;
    let project_id = crate::util::json_val::u64_opt(&project, "id")
        .ok_or_else(|| anyhow!("missing integer field `id`"))?;

    let mut contributors = Vec::new();
    let mut page = 1;
    loop {
        let mut url = api_base
            .join(&format!("api/v4/projects/{project_id}/repository/contributors"))
            .context("Failed to build GitLab contributors URL")?;
        url.query_pairs_mut().append_pair("per_page", "100").append_pair("page", &page.to_string());
        let mut req = client.get(url);
        if let Some(token) = token.as_ref() {
            req = req.header("PRIVATE-TOKEN", token);
        }
        let resp = req.send()?;
        if !resp.status().is_success() {
            warn_on_rate_limit("GitLab", resp.status(), "listing contributors");
            break;
        }
        let raw_contributors =
            crate::util::json_val::parse_slice(&crate::util::read_response_bytes(resp)?)?;
        let arr = raw_contributors
            .as_array()
            .ok_or_else(|| anyhow!("expected JSON array of GitLab contributors"))?;
        if arr.is_empty() {
            break;
        }
        for item in arr {
            contributors.push(GitLabContributor {
                name: crate::util::json_val::str_req(item, "name")?,
                email: crate::util::json_val::str_opt(item, "email"),
            });
        }
        page += 1;
    }

    let mut seen_users = HashSet::new();
    let mut users = Vec::new();
    for contributor in contributors {
        let query = contributor.email.as_deref().unwrap_or(&contributor.name);
        let mut url = api_base.join("api/v4/users").context("Failed to build GitLab users URL")?;
        url.query_pairs_mut().append_pair("search", query);
        let mut req = client.get(url);
        if let Some(token) = token.as_ref() {
            req = req.header("PRIVATE-TOKEN", token);
        }
        let resp = req.send()?;
        if !resp.status().is_success() {
            warn_on_rate_limit("GitLab", resp.status(), "searching for contributor users");
            continue;
        }
        let raw_users =
            crate::util::json_val::parse_slice(&crate::util::read_response_bytes(resp)?)?;
        let arr =
            raw_users.as_array().ok_or_else(|| anyhow!("expected JSON array of GitLab users"))?;
        let mut users_resp = Vec::with_capacity(arr.len());
        for item in arr {
            users_resp.push(GitLabUser {
                id: crate::util::json_val::u64_opt(item, "id")
                    .ok_or_else(|| anyhow!("missing integer field `id`"))?,
                name: crate::util::json_val::str_req(item, "name")?,
                email: crate::util::json_val::str_opt(item, "email"),
            });
        }
        let matching = users_resp.into_iter().find(|user| {
            contributor
                .email
                .as_ref()
                .zip(user.email.as_ref())
                .map(|(email, user_email)| email.eq_ignore_ascii_case(user_email))
                .unwrap_or_else(|| user.name.eq_ignore_ascii_case(&contributor.name))
        });
        let Some(user) = matching else {
            continue;
        };
        if !seen_users.insert(user.id) {
            continue;
        }
        users.push(user);
    }

    let (per_user_limit, total_limit) =
        determine_contributor_repo_limits(repo_clone_limit, users.len(), "GitLab");
    let progress = build_contributor_progress_bar(
        progress_enabled,
        users.len() as u64,
        "Enumerating GitLab contributor repositories...",
    );

    let mut repo_urls = Vec::new();
    let mut total_repo_count = 0usize;
    for user in users {
        if let Some(total_limit) = total_limit
            && total_repo_count >= total_limit
        {
            break;
        }
        let mut user_repo_count = 0usize;
        page = 1;
        loop {
            if let Some(per_user_limit) = per_user_limit
                && user_repo_count >= per_user_limit
            {
                break;
            }
            if let Some(total_limit) = total_limit
                && total_repo_count >= total_limit
            {
                break;
            }
            let mut url = api_base
                .join(&format!("api/v4/users/{}/projects", user.id))
                .context("Failed to build GitLab user projects URL")?;
            url.query_pairs_mut()
                .append_pair("per_page", "100")
                .append_pair("page", &page.to_string())
                .append_pair("order_by", "updated_at")
                .append_pair("sort", "desc");
            let mut req = client.get(url);
            if let Some(token) = token.as_ref() {
                req = req.header("PRIVATE-TOKEN", token);
            }
            let resp = req.send()?;
            if !resp.status().is_success() {
                warn_on_rate_limit("GitLab", resp.status(), "listing user projects");
                break;
            }
            let projects = parse_simple_projects(&crate::util::json_val::parse_slice(
                &crate::util::read_response_bytes(resp)?,
            )?)?;
            if projects.is_empty() {
                break;
            }
            for proj in projects {
                if let Some(per_user_limit) = per_user_limit
                    && user_repo_count >= per_user_limit
                {
                    break;
                }
                if let Some(total_limit) = total_limit
                    && total_repo_count >= total_limit
                {
                    break;
                }
                if should_exclude_repo(&proj.http_url_to_repo, &exclude_set) {
                    continue;
                }
                on_repo(&proj.http_url_to_repo, proj.id)?;
                repo_urls.push(proj.http_url_to_repo);
                user_repo_count += 1;
                total_repo_count += 1;
            }
            page += 1;
        }
        progress.inc(1);
    }

    kingfisher_core::sort_dedup(&mut repo_urls);
    progress.finish_and_clear();
    Ok(repo_urls)
}

fn warn_on_rate_limit(service: &str, status: StatusCode, action: &str) {
    if status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS {
        warn!("{service} API rate limit or access restriction while {action}: HTTP {status}");
    }
}

fn determine_contributor_repo_limits(
    repo_clone_limit: Option<usize>,
    user_count: usize,
    service: &str,
) -> (Option<usize>, Option<usize>) {
    let Some(limit) = repo_clone_limit else {
        return (None, None);
    };
    if user_count == 0 {
        return (Some(0), Some(limit));
    }
    if user_count > limit {
        let per_user_limit = std::cmp::max(1, limit / 100);
        info!(
            "Found {user_count} {service} contributors which exceeds repo-clone-limit {limit}. \
Consider increasing repo-clone-limit; sampling {per_user_limit} repos per user until the limit is reached."
        );
        return (Some(per_user_limit), Some(limit));
    }
    let per_user_limit = std::cmp::max(1, limit / user_count);
    (Some(per_user_limit), Some(limit))
}

fn build_contributor_progress_bar(
    progress_enabled: bool,
    length: u64,
    message: &str,
) -> ProgressBar {
    if progress_enabled {
        let style = ProgressStyle::with_template("{spinner} {msg} {pos}/{len} [{elapsed_precise}]")
            .expect("progress bar style template should compile");
        let pb = ProgressBar::new(length).with_style(style).with_message(message.to_string());
        pb.enable_steady_tick(Duration::from_millis(500));
        pb
    } else {
        ProgressBar::hidden()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn list_repositories(
    api_url: Url,
    ignore_certs: bool,
    progress_enabled: bool,
    users: &[String],
    include_snippets: bool,
    groups: &[String],
    all_groups: bool,
    include_subgroups: bool,
    exclude_repos: &[String],
    repo_filter: RepoType,
) -> Result<()> {
    let repo_specifiers = RepoSpecifiers {
        user: users.to_vec(),
        include_snippets,
        group: groups.to_vec(),
        all_groups,
        include_subgroups,
        repo_filter,
        exclude_repos: exclude_repos.to_vec(),
    };

    // Create a progress bar for displaying status
    let progress = if progress_enabled {
        let style = ProgressStyle::with_template("{spinner} {msg} [{elapsed_precise}]")
            .expect("progress bar style template should compile");
        let pb = ProgressBar::new_spinner().with_style(style).with_message("Fetching repositories");
        pb.enable_steady_tick(Duration::from_millis(500));
        pb
    } else {
        ProgressBar::hidden()
    };

    let repo_urls =
        enumerate_repo_urls(&repo_specifiers, api_url, ignore_certs, Some(progress.clone()))?;

    // Print repositories
    for url in repo_urls {
        println!("{}", url);
    }

    Ok(())
}

fn parse_repo(repo_url: &GitUrl) -> Option<(String, String)> {
    let url = Url::parse(repo_url.as_str()).ok()?;
    let host = match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        (None, _) => return None,
    };
    let mut path = url.path().trim_start_matches('/').to_string();
    if let Some(stripped) = path.strip_suffix(".git") {
        path = stripped.to_string();
    }
    Some((host, path))
}

pub fn wiki_url(repo_url: &GitUrl) -> Option<GitUrl> {
    let (host, path) = parse_repo(repo_url)?;
    let wiki = format!("https://{host}/{path}.wiki.git");
    GitUrl::from_str(&wiki).ok()
}

pub fn fetch_repo_items(
    repo_url: &GitUrl,
    api_url: &Url,
    ignore_certs: bool,
    output_root: &Path,
    datastore: &Arc<Mutex<findings_store::FindingsStore>>,
) -> Result<Vec<PathBuf>> {
    // Only fetch GitLab artifacts for repositories belonging to the explicitly
    // configured GitLab instance so KF_GITLAB_TOKEN is never sent to an
    // arbitrary scanned repository host.
    let Some(path) = git_host::repository_path(repo_url, api_url, "gitlab.com", "/api/v4") else {
        return Ok(Vec::new());
    };
    let segments = path
        .split('/')
        .map(|part| percent_encoding::percent_decode_str(part).decode_utf8())
        .collect::<std::result::Result<Vec<_>, _>>();
    let Ok(segments) = segments else { return Ok(Vec::new()) };
    if segments.len() < 2
        || segments.iter().any(|part| {
            part.is_empty()
                || matches!(part.as_ref(), "." | ".." | "-")
                || part.contains(['/', '\\'])
        })
    {
        return Ok(Vec::new());
    }
    let path = segments.join("/");
    let encoded = form_urlencoded::byte_serialize(path.as_bytes()).collect::<String>();
    let api_base = normalize_api_base(api_url);
    let api_prefix =
        if api_url.path().trim_end_matches('/').ends_with("/api/v4") { "" } else { "api/v4/" };
    let web_base = {
        let mut base = api_base.clone();
        let trimmed = base.path().trim_end_matches('/');
        let root_path = trimmed.strip_suffix("/api/v4").unwrap_or(trimmed);
        base.set_path(&format!("{}/", root_path.trim_end_matches('/')));
        base
    };
    let client = http_client::Client::builder()
        .resource_timeout(Duration::from_secs(30))
        .redirect(http_client::redirect::Policy::none())
        .danger_accept_invalid_certs(ignore_certs)
        .user_agent(GLOBAL_USER_AGENT.as_str())
        .build()
        .context("Failed to build GitLab artifact HTTP client")?;
    let token = gitlab_private_token();

    let mut dirs = Vec::new();

    let mut written_bytes = 0usize;
    let mut written_items = 0usize;
    let mut budget_exhausted = false;

    // Issues
    let issues_dir = output_root.join("gitlab_issues").join(path.replace('/', "_"));
    fs::create_dir_all(&issues_dir)?;
    let mut page = 1usize;
    let mut seen_issues: HashSet<u64> = HashSet::new();
    while page <= crate::util::ARTIFACT_MAX_PAGES && !budget_exhausted {
        let url = gitlab_api_url(
            &api_base,
            &format!(
                "{api_prefix}projects/{encoded}/issues?scope=all&state=all&per_page=100&page={page}"
            ),
        )?;
        let mut req = client.get(url);
        if let Some(ref token) = token {
            req = req.header("PRIVATE-TOKEN", token);
        }
        let resp = req.send()?;
        if !resp.status().is_success() {
            break;
        }
        let body = crate::util::read_response_bytes_limited(
            resp,
            crate::util::ARTIFACT_RESPONSE_MAX_BYTES,
        )?;
        let issues: Vec<Value> = serde_json::from_slice(&body)?;
        if issues.is_empty() {
            break;
        }
        let mut new_in_page = 0usize;
        for issue in issues {
            let number = issue.get("iid").and_then(|v| v.as_u64()).unwrap_or(0);
            if !seen_issues.insert(number) {
                continue;
            }
            new_in_page += 1;
            let title = issue.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let body = issue.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let content = format!("# {title}\n\n{body}");
            if written_items >= crate::util::ARTIFACT_MAX_ITEMS
                || written_bytes.saturating_add(content.len())
                    > crate::util::ARTIFACT_TOTAL_MAX_BYTES
            {
                warn!(
                    "Stopping GitLab artifact export after {written_items} items / {written_bytes} bytes (budget reached)"
                );
                budget_exhausted = true;
                break;
            }
            written_items += 1;
            written_bytes += content.len();
            let file_path = issues_dir.join(format!("issue_{number}.md"));
            fs::write(&file_path, content)?;
            let url = web_base
                .join(&format!("{path}/-/issues/{number}"))
                .map(|u| u.to_string())
                .unwrap_or_else(|_| {
                    format!("{}/{path}/-/issues/{number}", web_base.as_str().trim_end_matches('/'))
                });
            let mut ds = datastore.lock().unwrap();
            ds.register_repo_link(file_path, url);
        }
        if new_in_page == 0 {
            warn!("GitLab issues pagination repeated a previous page at page {page}; stopping");
            break;
        }
        page += 1;
    }
    if issues_dir.read_dir().ok().and_then(|mut d| d.next()).is_some() {
        dirs.push(issues_dir);
    }

    // Snippets
    let snippets_dir = output_root.join("gitlab_snippets").join(path.replace('/', "_"));
    fs::create_dir_all(&snippets_dir)?;
    page = 1;
    let mut seen_snippets: HashSet<u64> = HashSet::new();
    while page <= crate::util::ARTIFACT_MAX_PAGES && !budget_exhausted {
        let url = gitlab_api_url(
            &api_base,
            &format!("{api_prefix}projects/{encoded}/snippets?per_page=100&page={page}"),
        )?;
        let mut req = client.get(url);
        if let Some(ref token) = token {
            req = req.header("PRIVATE-TOKEN", token);
        }
        let resp = req.send()?;
        if !resp.status().is_success() {
            break;
        }
        let body = crate::util::read_response_bytes_limited(
            resp,
            crate::util::ARTIFACT_RESPONSE_MAX_BYTES,
        )?;
        let snippets: Vec<Value> = serde_json::from_slice(&body)?;
        if snippets.is_empty() {
            break;
        }
        let mut new_in_page = 0usize;
        for snip in snippets {
            if budget_exhausted {
                break;
            }
            if let Some(id) = snip.get("id").and_then(|v| v.as_u64()) {
                if !seen_snippets.insert(id) {
                    continue;
                }
                new_in_page += 1;
                let remaining = crate::util::ARTIFACT_TOTAL_MAX_BYTES.saturating_sub(written_bytes);
                if written_items >= crate::util::ARTIFACT_MAX_ITEMS || remaining == 0 {
                    warn!(
                        "Stopping GitLab artifact export after {written_items} items / {written_bytes} bytes (budget reached)"
                    );
                    budget_exhausted = true;
                    break;
                }
                let raw_url = gitlab_api_url(
                    &api_base,
                    &format!("{api_prefix}projects/{encoded}/snippets/{id}/raw"),
                )?;
                let mut req_s = client.get(raw_url);
                if let Some(ref token) = token {
                    req_s = req_s.header("PRIVATE-TOKEN", token);
                }
                let raw_resp = req_s.send()?;
                if !raw_resp.status().is_success() {
                    continue;
                }
                let cap = crate::util::ARTIFACT_RESPONSE_MAX_BYTES.min(remaining);
                let raw = match crate::util::read_response_bytes_limited(raw_resp, cap) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        warn!(
                            "Skipping GitLab snippet {id} because response exceeded size limit ({err})"
                        );
                        continue;
                    }
                };
                written_items += 1;
                written_bytes += raw.len();
                let file_path = snippets_dir.join(format!("snippet_{id}"));
                fs::write(&file_path, raw)?;
                let url = web_base
                    .join(&format!("{path}/-/snippets/{id}"))
                    .map(|u| u.to_string())
                    .unwrap_or_else(|_| {
                        format!(
                            "{}/{path}/-/snippets/{id}",
                            web_base.as_str().trim_end_matches('/')
                        )
                    });
                let mut ds = datastore.lock().unwrap();
                ds.register_repo_link(file_path, url);
            }
        }
        if new_in_page == 0 {
            warn!("GitLab snippets pagination repeated a previous page at page {page}; stopping");
            break;
        }
        page += 1;
    }
    if snippets_dir.read_dir().ok().and_then(|mut d| d.next()).is_some() {
        dirs.push(snippets_dir);
    }

    Ok(dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn repository_id_lookup_rejects_encoded_path_separators() {
        let server = wiremock::MockServer::start().await;
        let api = Url::parse(&server.uri()).unwrap();
        for path in [
            "group/foo%2Fbar.git",
            "group/foo%2fbar.git",
            "group/foo%5Cbar.git",
            "group/%2D/repo.git",
            "group/foo%FFbar.git",
        ] {
            let repo = format!("{}/{path}", server.uri()).parse().unwrap();
            assert_eq!(fetch_repository_id(&repo, &api, false).unwrap(), None, "{path}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn parse_excluded_project_variants() {
        assert_eq!(parse_excluded_project("Group/Project").as_deref(), Some("group/project"));
        assert_eq!(parse_excluded_project("group/project.git").as_deref(), Some("group/project"));
        assert_eq!(
            parse_excluded_project("https://gitlab.com/Group/Project.git").as_deref(),
            Some("group/project")
        );
        assert_eq!(
            parse_excluded_project("git@gitlab.com:Group/Sub/Project.git").as_deref(),
            Some("group/sub/project")
        );
        assert_eq!(
            parse_excluded_project("ssh://git@gitlab.example.com/Group/Sub/Project.git").as_deref(),
            Some("group/sub/project")
        );
        assert_eq!(
            parse_excluded_project("  group/sub/project  ").as_deref(),
            Some("group/sub/project")
        );
        assert_eq!(parse_excluded_project("not-a-project"), None);
    }

    #[test]
    fn should_exclude_repo_matches_normalized_paths() {
        let excludes = build_exclude_matcher(&["Group/Sub/Project".to_string()]);
        assert!(should_exclude_repo("https://gitlab.com/group/sub/project.git", &excludes));
        assert!(!should_exclude_repo("https://gitlab.com/group/other/project.git", &excludes));
    }

    #[test]
    fn should_exclude_repo_matches_ssh_urls() {
        let excludes = build_exclude_matcher(&["group/sub/project".to_string()]);
        assert!(should_exclude_repo(
            "ssh://git@gitlab.example.com/group/sub/project.git",
            &excludes
        ));
    }

    #[test]
    fn should_exclude_repo_matches_globs() {
        let excludes = build_exclude_matcher(&["group/**/archive-*".to_string()]);
        assert!(should_exclude_repo("https://gitlab.com/group/sub/archive-2023.git", &excludes));
        assert!(!should_exclude_repo("https://gitlab.com/group/sub/project.git", &excludes));
    }

    #[test]
    fn normalize_api_base_preserves_port_and_path() {
        let url = Url::parse("https://gitlab.example.com:8443/gitlab").unwrap();
        let normalized = normalize_api_base(&url);
        assert_eq!(normalized.as_str(), "https://gitlab.example.com:8443/gitlab/");
        assert_eq!(
            gitlab_api_url(&normalized, "api/v4/groups/example").unwrap().as_str(),
            "https://gitlab.example.com:8443/gitlab/api/v4/groups/example"
        );
    }

    #[test]
    fn parse_repo_preserves_custom_port() {
        let repo = GitUrl::from_str("https://gitlab.example.com:8443/group/project.git").unwrap();
        assert_eq!(
            parse_repo(&repo),
            Some(("gitlab.example.com:8443".to_string(), "group/project".to_string()))
        );
    }

    #[tokio::test]
    async fn fetch_repo_items_refuses_mismatched_lookalike_host() {
        let attacker = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&attacker)
            .await;

        let repo_url = GitUrl::from_str(&format!("{}/group/project.git", attacker.uri())).unwrap();
        let api_url = Url::parse("https://gitlab.com/").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ds = Arc::new(Mutex::new(crate::findings_store::FindingsStore::new(
            dir.path().to_path_buf(),
        )));

        let dirs = fetch_repo_items(&repo_url, &api_url, false, dir.path(), &ds).unwrap();
        assert!(dirs.is_empty());
        assert!(attacker.received_requests().await.unwrap().is_empty());
    }
}

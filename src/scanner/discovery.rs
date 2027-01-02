//! Discover source-host repositories and stream fetched artifacts to scan workers.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context, Result};
use kingfisher_scanner::validation::limits;
use log::{debug, error};

use super::{
    NoScanInputsError, clone_or_update_git_repos_streaming, enumerate_azure_repos,
    enumerate_bitbucket_repos, enumerate_github_repos, enumerate_huggingface_repos,
    repos::{
        effective_clone_destination, enumerate_gitea_repos, enumerate_gitlab_repos,
        fetch_confluence_pages, fetch_git_host_artifacts, fetch_jira_issues,
        fetch_postman_resources, fetch_slack_messages, fetch_teams_messages,
    },
    save_docker_archives, save_docker_images,
};
use crate::{
    azure, bitbucket,
    cli::{commands::scan, global},
    findings_store::FindingsStore,
    gitea, github, gitlab,
    scan_audit::SharedScanAudit,
};

fn enumerate_all_repos(
    args: &scan::ScanArgs,
    global_args: &global::GlobalArgs,
    github_event_targets: &[github::GitHubEventScanTarget],
    datastore: &Arc<Mutex<FindingsStore>>,
    canceled: &AtomicBool,
    on_repo: &mut (dyn FnMut(crate::git_url::GitUrl) -> Result<()> + Send),
) -> Result<Vec<crate::git_url::GitUrl>> {
    let mut repo_urls = Vec::new();
    let mut seen = kingfisher_core::fx_hash::FxHashSet::default();
    let mut emit = |url: crate::git_url::GitUrl| -> Result<()> {
        let mut urls = vec![url.clone()];
        if args.input_specifier_args.repo_artifacts {
            urls.extend(
                [
                    github::wiki_url(&url),
                    gitlab::wiki_url(&url),
                    gitea::wiki_url(&url),
                    bitbucket::wiki_url(&url),
                    azure::wiki_url(&url),
                ]
                .into_iter()
                .flatten(),
            );
        }
        for url in urls {
            if seen.insert(url.clone()) {
                on_repo(url.clone())?;
                repo_urls.push(url);
            }
        }
        Ok(())
    };
    let mut pending = kingfisher_core::fx_hash::FxHashSet::default();
    let mut explicit = args
        .input_specifier_args
        .git_url
        .iter()
        .filter(|url| pending.insert((*url).clone()))
        .enumerate();
    let lookup_args = Arc::new(args.clone());
    let lookup_globals = Arc::new(global_args.clone());
    let network_limits = limits::NetworkLimits::current();
    let max_in_flight = args.num_jobs.clamp(1, 16);
    let (done_tx, done_rx) = crossbeam_channel::bounded(max_in_flight);
    let mut in_flight = 0usize;
    let mut completed = kingfisher_core::fx_hash::FxHashMap::default();
    let mut next = 0;
    loop {
        if canceled.load(Ordering::Relaxed) {
            return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
        }
        // Dispatch the bounded window on background worker threads independently of
        // emit(): clone-channel backpressure must not stop in-flight HTTP requests.
        // Count completed, not-yet-emitted results too, to bound the reorder buffer.
        while in_flight + completed.len() < max_in_flight {
            let Some((index, url)) = explicit.next() else { break };
            let url = url.clone();
            let args = Arc::clone(&lookup_args);
            let globals = Arc::clone(&lookup_globals);
            let datastore = Arc::clone(datastore);
            let done_tx = done_tx.clone();
            in_flight += 1;
            std::thread::spawn(move || {
                network_limits.sync_scope(|| {
                    // Optional metadata must never prevent an otherwise successful scan.
                    let needs_id = datastore.lock().unwrap().repo_id(url.as_str()).is_none();
                    if needs_id {
                        match super::repos::fetch_repository_id(&url, &args, &globals) {
                            Ok(Some(id)) => {
                                datastore.lock().unwrap().register_repo_id(url.as_str(), id)
                            }
                            Ok(None) => {}
                            Err(error) => {
                                debug!("Could not resolve repository ID for {url}: {error:#}")
                            }
                        }
                    }
                    let _ = done_tx.send((index, url));
                });
            });
        }
        if in_flight == 0 {
            break;
        }
        let (index, url) = done_rx.recv().context("repository metadata lookup thread panicked")?;
        in_flight -= 1;
        completed.insert(index, url);
        // Preserve explicit target order, including clone-limit selection.
        while let Some(url) = completed.remove(&next) {
            emit(url)?;
            next += 1;
        }
    }
    for target in github_event_targets {
        emit(target.repo_url.clone())?;
    }
    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    enumerate_github_repos(args, global_args, datastore, &mut emit)?;
    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    enumerate_gitlab_repos(args, global_args, datastore, &mut emit)?;
    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    for url in enumerate_gitea_repos(args, global_args, datastore)? {
        emit(url)?;
    }
    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    for url in enumerate_huggingface_repos(args, global_args, datastore)? {
        emit(url)?;
    }
    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    for url in enumerate_bitbucket_repos(args, global_args, datastore)? {
        emit(url)?;
    }
    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    for url in enumerate_azure_repos(args, global_args, datastore)? {
        emit(url)?;
    }
    Ok(repo_urls)
}

pub(super) fn github_event_targets_by_root(
    targets: &[github::GitHubEventScanTarget],
    args: &scan::ScanArgs,
    datastore: &Arc<Mutex<FindingsStore>>,
) -> HashMap<PathBuf, Vec<github::GitHubEventScanTarget>> {
    let ds = datastore.lock().unwrap();
    let mut by_root: HashMap<PathBuf, Vec<github::GitHubEventScanTarget>> = HashMap::new();
    for target in targets {
        let root = effective_clone_destination(&ds, &args.input_specifier_args, &target.repo_url);
        by_root.entry(root).or_default().push(target.clone());
    }
    for targets in by_root.values_mut() {
        kingfisher_core::sort_dedup(targets);
    }
    by_root
}

pub(super) fn scan_args_for_github_event_target(
    args: &scan::ScanArgs,
    target: &github::GitHubEventScanTarget,
) -> scan::ScanArgs {
    let mut target_args = args.clone();
    let input = &mut target_args.input_specifier_args;
    input.since_commit = None;
    input.staged = false;
    input.branch = None;
    input.branch_root = false;
    input.branch_root_commit = None;

    let (branch, branch_root_commit) = git_refs_for_github_event_selector(&target.selector);
    input.branch = branch;
    input.branch_root_commit = branch_root_commit;

    target_args
}

fn git_refs_for_github_event_selector(
    selector: &github::GitHubEventScanSelector,
) -> (Option<String>, Option<String>) {
    match selector {
        github::GitHubEventScanSelector::Repository => (None, None),
        github::GitHubEventScanSelector::Branch(ref_name) => (Some(ref_name.clone()), None),
        github::GitHubEventScanSelector::Commit(sha) => (Some(sha.clone()), Some(sha.clone())),
    }
}

/// Spawns a background thread to clone/update git repositories, streaming results via a channel.
pub(super) fn start_repo_cloning(
    repo_urls: crossbeam_channel::Receiver<crate::git_url::GitUrl>,
    args: &scan::ScanArgs,
    global_args: &global::GlobalArgs,
    datastore: &Arc<Mutex<FindingsStore>>,
    audit: &SharedScanAudit,
    repo_tx: crossbeam_channel::Sender<PathBuf>,
) -> Option<std::thread::JoinHandle<()>> {
    let clone_args = args.clone();
    let clone_globals = global_args.clone();
    let clone_datastore = Arc::clone(datastore);
    let clone_audit = Arc::clone(audit);
    let clone_repo_tx = repo_tx.clone();

    // Tokio task-local policies do not cross native thread boundaries.
    let network_limits = kingfisher_scanner::validation::limits::NetworkLimits::current();
    let handle = std::thread::spawn(move || {
        network_limits.sync_scope(|| {
            if let Err(e) = clone_or_update_git_repos_streaming(
                &clone_args,
                &clone_globals,
                repo_urls,
                &clone_datastore,
                &clone_audit,
                |path| clone_repo_tx.send(path).is_ok(),
            ) {
                error!("Failed to fetch one or more Git repositories: {e}");
            }
        })
    });
    drop(repo_tx);
    Some(handle)
}

pub(super) struct ArtifactFetchHandle {
    done_rx: crossbeam_channel::Receiver<std::thread::Result<Result<()>>>,
    cancel_tx: Option<crossbeam_channel::Sender<()>>,
    cancel_rx: crossbeam_channel::Receiver<()>,
    canceled: Arc<AtomicBool>,
    audit: SharedScanAudit,
}

impl ArtifactFetchHandle {
    pub(super) fn cancel(&mut self) {
        self.canceled.store(true, Ordering::Release);
        drop(self.cancel_tx.take());
    }

    pub(super) fn join(self) -> std::thread::Result<Result<()>> {
        crossbeam_channel::select_biased! {
            recv(self.done_rx) -> res => match res {
                Ok(thread_result) => thread_result,
                Err(_) => Err(Box::new("artifact fetch thread exited unexpectedly")),
            },
            recv(self.cancel_rx) -> _ => {
                self.audit.lock().unwrap().run_failed();
                Ok(Err(anyhow::anyhow!(
                    "repository discovery or artifact fetching canceled"
                )))
            }
        }
    }
}

/// Spawns a dedicated thread that discovers repositories into `url_tx`, then
/// streams artifact directories into `out_tx` as each fetch completes.
/// Decoupling onto its own thread ensures discovery and artifact fetching make
/// progress while the scan loops on the parent thread block on sync `repo_rx.iter()`.
///
/// # Panics
///
/// Panics if the OS refuses to spawn the worker thread (e.g. resource
/// exhaustion). This is treated as unrecoverable on the main scan path
/// because every other concurrent component would face the same limit.
#[allow(clippy::too_many_arguments)]
pub(super) fn start_discovery_and_artifact_fetching(
    args: &scan::ScanArgs,
    global_args: &global::GlobalArgs,
    github_event_targets: Vec<github::GitHubEventScanTarget>,
    url_tx: crossbeam_channel::Sender<crate::git_url::GitUrl>,
    audit: &SharedScanAudit,
    has_huggingface_buckets: bool,
    datastore: &Arc<Mutex<FindingsStore>>,
    out_tx: crossbeam_channel::Sender<PathBuf>,
    progress_enabled: bool,
) -> ArtifactFetchHandle {
    let args = args.clone();
    let global_args = global_args.clone();
    let audit_worker = Arc::clone(audit);
    let datastore = Arc::clone(datastore);
    let network_limits = limits::NetworkLimits::current();
    let canceled = Arc::new(AtomicBool::new(false));
    let canceled_worker = Arc::clone(&canceled);
    let (done_tx, done_rx) = crossbeam_channel::bounded(1);
    let (cancel_tx, cancel_rx) = crossbeam_channel::bounded(0);
    std::thread::Builder::new()
        .name("artifact-fetcher".to_string())
        .spawn(move || {
            // Keep a clone of `out_tx` open until after `done_tx.send(...)` so a
            // normal scan finishing `repo_rx.iter()` and calling `cancel()` before
            // `join()` always observes the completed result in `done_rx` first.
            let keep_open = out_tx.clone();
            let thread_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                network_limits.sync_scope(|| -> Result<()> {
                    let repo_urls = enumerate_all_repos(
                        &args,
                        &global_args,
                        &github_event_targets,
                        &datastore,
                        &canceled_worker,
                        &mut |url| {
                            audit_worker.lock().unwrap().discover_remote(url.as_str());
                            url_tx.send(url).context("Repository cloning stopped during discovery")
                        },
                    )?;
                    drop(url_tx);
                    let input = &args.input_specifier_args;
                    if repo_urls.is_empty()
                        && input.path_inputs.is_empty()
                        && input.s3_bucket.is_none()
                        && input.gcs_bucket.is_none()
                        && input.azure_blob.is_none()
                        && !has_huggingface_buckets
                        && !input.has_artifact_sources()
                    {
                        return Err(NoScanInputsError.into());
                    }
                    fetch_all_artifacts(
                        &args,
                        &global_args,
                        &repo_urls,
                        &datastore,
                        &canceled_worker,
                        out_tx,
                        progress_enabled,
                    )
                })
            }));
            if matches!(&thread_res, Ok(Err(_)) | Err(_)) {
                audit_worker.lock().unwrap().run_failed();
            }
            let _ = done_tx.send(thread_res);
            drop(keep_open);
        })
        .expect("failed to spawn artifact-fetcher thread");
    ArtifactFetchHandle {
        done_rx,
        cancel_tx: Some(cancel_tx),
        cancel_rx,
        canceled,
        audit: Arc::clone(audit),
    }
}

/// Fetches artifacts from various platforms (issues, wikis, Jira, Confluence,
/// Slack, Docker) and streams each produced directory into `out_tx` as soon
/// as it is ready, so the scan loop can process them concurrently with
/// further fetches and with cloning. Returns when all sources are exhausted
/// or when the receiver has been dropped (scan aborted).
fn fetch_all_artifacts(
    args: &scan::ScanArgs,
    global_args: &global::GlobalArgs,
    repo_urls: &[crate::git_url::GitUrl],
    datastore: &Arc<Mutex<FindingsStore>>,
    canceled: &AtomicBool,
    out_tx: crossbeam_channel::Sender<PathBuf>,
    progress_enabled: bool,
) -> Result<()> {
    let bitbucket_auth = bitbucket::AuthConfig::from_env();
    let bitbucket_host =
        args.input_specifier_args.bitbucket_api_url.host_str().map(|s| s.to_string());

    let push = |dir: PathBuf, tx: &crossbeam_channel::Sender<PathBuf>| -> bool {
        // send blocks on bounded channel (intended backpressure); errors
        // only happen if all receivers have been dropped (scan aborted).
        match tx.send(dir) {
            Ok(()) => true,
            Err(_) => {
                debug!("scan channel closed; stopping artifact fetcher");
                false
            }
        }
    };

    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }

    if args.input_specifier_args.repo_artifacts {
        fetch_git_host_artifacts(
            repo_urls,
            &args.input_specifier_args.github_api_url,
            &args.input_specifier_args.gitlab_api_url,
            &args.input_specifier_args.bitbucket_api_url,
            &bitbucket_auth,
            bitbucket_host.clone(),
            global_args,
            datastore,
            args.num_jobs,
            out_tx.clone(),
        )?;
    }

    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    for d in fetch_jira_issues(args, global_args, datastore)? {
        if !push(d, &out_tx) {
            return Ok(());
        }
    }

    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    for d in fetch_confluence_pages(args, global_args, datastore)? {
        if !push(d, &out_tx) {
            return Ok(());
        }
    }

    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    for d in fetch_slack_messages(args, global_args, datastore)? {
        if !push(d, &out_tx) {
            return Ok(());
        }
    }

    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    for d in fetch_teams_messages(args, global_args, datastore)? {
        if !push(d, &out_tx) {
            return Ok(());
        }
    }

    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    for d in fetch_postman_resources(args, global_args, datastore)? {
        if !push(d, &out_tx) {
            return Ok(());
        }
    }

    if canceled.load(Ordering::Relaxed) {
        return Err(anyhow::anyhow!("repository discovery or artifact fetching canceled"));
    }
    if !args.input_specifier_args.docker_image.is_empty()
        || !args.input_specifier_args.docker_archive.is_empty()
    {
        let clone_root = {
            let ds = datastore.lock().unwrap();
            ds.clone_root()
        };
        let mut docker_dirs = Vec::new();
        docker_dirs.extend(save_docker_images(
            &args.input_specifier_args.docker_image,
            &clone_root,
            progress_enabled,
            args.content_filtering_args.resource_limits(),
            global_args.allow_internal_ips,
        )?);
        docker_dirs.extend(save_docker_archives(
            &args.input_specifier_args.docker_archive,
            &clone_root,
            progress_enabled,
            args.content_filtering_args.resource_limits(),
        )?);
        for (dir, source) in docker_dirs {
            {
                let mut ds = datastore.lock().unwrap();
                ds.register_docker_image(dir.clone(), source);
            }
            if !push(dir, &out_tx) {
                return Ok(());
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{github::GitHubEventScanSelector, scan_audit::ScanAuditCollector};
    use std::time::Duration;

    #[tokio::test]
    async fn explicit_repository_metadata_lookups_are_bounded_and_concurrent() {
        use http::{Response, header};
        use http_body_util::Full;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let requests = Arc::new(AtomicUsize::new(0));
        let observed = requests.clone();
        let first_window = Arc::new(tokio::sync::Barrier::new(2));
        let listener =
            tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = crate::http_test_fixture::serve(listener, move |request| {
            let observed = Arc::clone(&observed);
            let first_window = Arc::clone(&first_window);
            async move {
                observed.fetch_add(1, Ordering::SeqCst);
                let path = request.uri().path();
                if path.ends_with("repo-0") || path.ends_with("repo-1") {
                    // Neither response can arrive until both requests have
                    // started. Do not infer concurrency from a short sleep.
                    first_window.wait().await;
                }
                Response::builder()
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(r#"{"id":42}"#.into()))
                    .unwrap()
            }
        });
        let mut args = crate::direct_validate::create_minimal_scan_args();
        args.num_jobs = 2;
        args.input_specifier_args.github_api_url = base.parse().unwrap();
        args.input_specifier_args.git_url =
            (0..3).map(|index| format!("{base}/acme/repo-{index}.git").parse().unwrap()).collect();
        let command =
            crate::cli::CommandLineArgs::try_parse_from(["kingfisher", "scan", "."]).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(FindingsStore::new(directory.path().to_path_buf())));
        let emitted = temp_env::async_with_vars(
            [
                ("KF_GITHUB_TOKEN", None::<&str>),
                ("KF_GITHUB_APP_ID", None),
                ("KF_GITHUB_APP_INSTALLATION_ID", None),
                ("KF_GITHUB_APP_PRIVATE_KEY", None),
                ("KF_GITHUB_APP_PRIVATE_KEY_PATH", None),
            ],
            async {
                let args = args.clone();
                let global_args = command.global_args.clone();
                let store = Arc::clone(&store);
                let requests = Arc::clone(&requests);
                tokio::task::spawn_blocking(move || {
                    let canceled = AtomicBool::new(false);
                    let mut emitted = Vec::new();
                    enumerate_all_repos(&args, &global_args, &[], &store, &canceled, &mut |url| {
                        if emitted.is_empty() {
                            assert_eq!(requests.load(Ordering::SeqCst), 2, "metadata lookups must overlap without exceeding the configured concurrency");
                        }
                        assert!(
                            store.lock().unwrap().repo_id(url.as_str()).is_some(),
                            "ID must be registered before scanning starts"
                        );
                        emitted.push(url);
                        Ok(())
                    })
                    .unwrap();
                    emitted
                })
                .await
                .unwrap()
            },
        )
        .await;
        assert_eq!(emitted, args.input_specifier_args.git_url);
        assert_eq!(requests.load(Ordering::SeqCst), 3);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn explicit_repository_metadata_survives_clone_channel_backpressure() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(|request: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": 42})).set_delay(
                    if request.url.path().ends_with("repo-0") {
                        Duration::from_millis(100)
                    } else {
                        Duration::from_millis(300)
                    },
                )
            })
            .expect(3)
            .mount(&server)
            .await;
        let mut args = crate::direct_validate::create_minimal_scan_args();
        args.num_jobs = 3;
        args.input_specifier_args.github_api_url = server.uri().parse().unwrap();
        args.input_specifier_args.git_url = (0..3)
            .map(|index| format!("{}/acme/repo-{index}.git", server.uri()).parse().unwrap())
            .collect();
        let command =
            crate::cli::CommandLineArgs::try_parse_from(["kingfisher", "scan", "."]).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(FindingsStore::new(directory.path().to_path_buf())));
        let (tx, rx) = crossbeam_channel::bounded(0);
        let (blocked_tx, blocked_rx) = crossbeam_channel::bounded(1);
        let receiver = std::thread::spawn(move || {
            // Metadata requests time out after 5s. Hold the first emit longer
            // than that while the other responses arrive independently.
            blocked_rx.recv().unwrap();
            std::thread::sleep(Duration::from_secs(6));
            rx.into_iter().collect::<Vec<_>>()
        });
        temp_env::async_with_vars(
            [
                ("KF_GITHUB_TOKEN", None::<&str>),
                ("KF_GITHUB_APP_ID", None),
                ("KF_GITHUB_APP_INSTALLATION_ID", None),
                ("KF_GITHUB_APP_PRIVATE_KEY", None),
                ("KF_GITHUB_APP_PRIVATE_KEY_PATH", None),
            ],
            async {
                let args = args.clone();
                let global_args = command.global_args.clone();
                let store = Arc::clone(&store);
                let tx = tx.clone();
                tokio::task::spawn_blocking(move || {
                    let canceled = AtomicBool::new(false);
                    let mut first = true;
                    enumerate_all_repos(&args, &global_args, &[], &store, &canceled, &mut |url| {
                        assert!(store.lock().unwrap().repo_id(url.as_str()).is_some());
                        if first {
                            blocked_tx.send(()).unwrap();
                            first = false;
                        }
                        tx.send(url).unwrap();
                        Ok(())
                    })
                    .unwrap();
                })
                .await
                .unwrap();
            },
        )
        .await;
        drop(tx);
        assert_eq!(receiver.join().unwrap(), args.input_specifier_args.git_url);
    }

    #[tokio::test]
    async fn canceled_artifact_fetch_does_not_wait_for_provider_response() {
        use super::*;
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

        let server = MockServer::start().await;
        let received = Arc::new(tokio::sync::Notify::new());
        let observed = received.clone();
        Mock::given(path("/rest/api/content/search"))
            .respond_with(move |_: &wiremock::Request| {
                observed.notify_one();
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"results": [], "_links": {}}))
                    .set_delay(Duration::from_secs(30))
            })
            .mount(&server)
            .await;
        let command = crate::cli::CommandLineArgs::try_parse_from([
            "kingfisher",
            "scan",
            "confluence",
            "--url",
            &server.uri(),
            "--cql",
            "label = secret",
        ])
        .unwrap();
        let crate::cli::global::Command::Scan(scan) = command.command else { panic!() };
        let scan::ScanOperation::Scan(args) = scan.into_operation().unwrap() else { panic!() };
        let dir = tempfile::tempdir().unwrap();
        let datastore = Arc::new(Mutex::new(FindingsStore::new(dir.path().to_path_buf())));
        let audit = Arc::new(Mutex::new(
            ScanAuditCollector::new("2026-01-01T00:00:00Z".into(), None).unwrap(),
        ));
        let (url_tx, _url_rx) = crossbeam_channel::bounded(1);
        let (out_tx, _out_rx) = crossbeam_channel::bounded(1);
        temp_env::async_with_vars(
            [("KF_CONFLUENCE_TOKEN", Some("test-token")), ("KF_CONFLUENCE_USER", None)],
            async {
                let mut handle = start_discovery_and_artifact_fetching(
                    &args,
                    &command.global_args,
                    vec![],
                    url_tx,
                    &audit,
                    false,
                    &datastore,
                    out_tx,
                    false,
                );
                tokio::time::timeout(Duration::from_secs(5), received.notified()).await.unwrap();
                handle.cancel();
                let result = tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::task::spawn_blocking(move || handle.join()),
                )
                .await
                .expect("cancellation must interrupt provider I/O")
                .unwrap()
                .unwrap();
                assert!(result.unwrap_err().to_string().contains("canceled"));
            },
        )
        .await;
    }

    #[test]
    fn github_event_targets_by_root_matches_effective_clone_destination() {
        let command = crate::cli::CommandLineArgs::try_parse_from([
            "kingfisher",
            "scan",
            "--branch",
            "main",
            "github",
            "--user",
            "octocat",
            "--public-events",
        ])
        .unwrap();
        let crate::cli::global::Command::Scan(scan) = command.command else { panic!() };
        let scan::ScanOperation::Scan(args) = scan.into_operation().unwrap() else { panic!() };
        let dir = tempfile::tempdir().unwrap();
        let datastore = Arc::new(Mutex::new(FindingsStore::new(dir.path().to_path_buf())));
        let repo_url: crate::git_url::GitUrl =
            "https://github.com/octocat/hello.git".parse().unwrap();
        let targets = vec![github::GitHubEventScanTarget {
            repo_url: repo_url.clone(),
            selector: GitHubEventScanSelector::Commit(
                "0123456789abcdef0123456789abcdef01234567".to_owned(),
            ),
        }];
        let by_root = github_event_targets_by_root(&targets, &args, &datastore);
        let expected_root = effective_clone_destination(
            &datastore.lock().unwrap(),
            &args.input_specifier_args,
            &repo_url,
        );
        assert!(by_root.contains_key(&expected_root));
        // Event scanning forces full clones rather than narrowing to --branch.
        assert_eq!(expected_root, datastore.lock().unwrap().clone_destination(&repo_url));
    }

    #[test]
    fn github_event_commit_selector_scans_commit_diff() {
        let sha = "0123456789abcdef0123456789abcdef01234567".to_string();

        let (branch, branch_root_commit) =
            git_refs_for_github_event_selector(&GitHubEventScanSelector::Commit(sha.clone()));

        assert_eq!(branch.as_deref(), Some(sha.as_str()));
        assert_eq!(branch_root_commit.as_deref(), Some(sha.as_str()));
    }

    #[test]
    fn github_event_branch_selector_scans_branch_tip() {
        let (branch, branch_root_commit) = git_refs_for_github_event_selector(
            &GitHubEventScanSelector::Branch("feature/secrets".to_string()),
        );

        assert_eq!(branch.as_deref(), Some("feature/secrets"));
        assert!(branch_root_commit.is_none());
    }

    #[test]
    fn github_event_repository_selector_uses_default_scan_scope() {
        let (branch, branch_root_commit) =
            git_refs_for_github_event_selector(&GitHubEventScanSelector::Repository);

        assert!(branch.is_none());
        assert!(branch_root_commit.is_none());
    }
}

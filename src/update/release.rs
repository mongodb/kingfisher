//! The small subset of GitHub releases needed by Kingfisher's updater.
//!
//! Keep executable replacement in `self-replace`: replacing a running Windows
//! image safely is not the same operation as renaming a file on Unix.

use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use kingfisher_core::hex;
use kingfisher_core::json_de::Obj;
#[cfg(test)]
use kingfisher_core::url;
use kingfisher_core::url::Url;
use kingfisher_scanner::__cli_internals::crypto_hash;
use kingfisher_scanner::validation::http_client::{self, Client, header};

const API_URL: &str = "https://api.github.com";
const MAX_METADATA_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_EXECUTABLE_BYTES: u64 = 1024 * 1024 * 1024;

/// Compact SemVer 2.0.0 version parser and comparator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<String>,
    build: Option<String>,
}

impl SemVer {
    #[cfg(test)]
    pub(super) fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self { major, minor, patch, pre: Vec::new(), build: None }
    }

    pub(super) fn parse(input: &str) -> Result<Self> {
        let (without_build, build) = match input.split_once('+') {
            Some((rest, b)) => {
                ensure!(!b.is_empty(), "empty SemVer build metadata");
                for part in b.split('.') {
                    ensure!(
                        !part.is_empty()
                            && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
                        "invalid SemVer build identifier"
                    );
                }
                (rest, Some(b.to_owned()))
            }
            None => (input, None),
        };
        let (core, pre) = match without_build.split_once('-') {
            Some((c, p)) => {
                ensure!(!p.is_empty(), "empty SemVer pre-release");
                let mut parts = Vec::new();
                for part in p.split('.') {
                    ensure!(
                        !part.is_empty()
                            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                        "invalid SemVer pre-release identifier"
                    );
                    if part.bytes().all(|b| b.is_ascii_digit())
                        && part.len() > 1
                        && part.starts_with('0')
                    {
                        bail!("leading zero in numeric SemVer pre-release identifier");
                    }
                    parts.push(part.to_owned());
                }
                (c, parts)
            }
            None => (without_build, Vec::new()),
        };
        let mut nums = core.split('.');
        let parse_num = |s: Option<&str>| -> Result<u64> {
            let s = s.ok_or_else(|| anyhow!("missing SemVer numeric component"))?;
            ensure!(
                !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()),
                "invalid SemVer numeric component"
            );
            ensure!(s.len() == 1 || !s.starts_with('0'), "leading zero in SemVer component");
            Ok(s.parse()?)
        };
        let major = parse_num(nums.next())?;
        let minor = parse_num(nums.next())?;
        let patch = parse_num(nums.next())?;
        ensure!(nums.next().is_none(), "unexpected extra SemVer component");
        Ok(Self { major, minor, patch, pre, build })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => {
                    for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                        let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => a.cmp(b),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    self.pre.len().cmp(&other.pre.len())
                }
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for SemVer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre.join("."))?;
        }
        if let Some(build) = &self.build {
            write!(f, "+{build}")?;
        }
        Ok(())
    }
}

pub(super) struct Asset {
    name: String,
    url: String,
    digest: Option<String>,
}

impl Asset {
    fn from_value(v: serde_json::Value) -> Result<Self> {
        let mut obj = Obj::from_value(v)?;
        Ok(Self {
            name: obj.req_str("name")?,
            url: obj.req_str("url")?,
            digest: obj.opt_str("digest")?,
        })
    }
}

pub(super) struct Release {
    pub version: SemVer,
    assets: Vec<Asset>,
}

pub(super) struct Updater {
    client: Client,
    api_url: Url,
    #[cfg(test)]
    mock_http_origin: Option<url::Origin>,
}

impl Updater {
    pub fn new(base_url: Option<&str>) -> Result<Self> {
        let api_url = Url::parse(base_url.unwrap_or(API_URL))?;
        ensure!(api_url.scheme() == "https", "Update URLs must use HTTPS");
        let client = Self::client_builder().build()?;
        Ok(Self {
            client,
            api_url,
            #[cfg(test)]
            mock_http_origin: None,
        })
    }

    fn client_builder() -> http_client::ClientBuilder {
        Client::builder()
            .user_agent(concat!("kingfisher/", env!("CARGO_PKG_VERSION")))
            // Authenticate both the metadata (including its digest) and the archive.
            // Enforce this in the transport too, including every redirect hop.
            .https_only(true)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
    }

    #[cfg(test)]
    pub(super) fn for_mock_server(base_url: &str) -> Result<Self> {
        let api_url = Url::parse(base_url)?;
        ensure!(
            api_url.scheme() == "http"
                && api_url.host().is_some_and(|host| match host {
                    url::Host::Ipv4(address) => address.is_loopback(),
                    url::Host::Ipv6(address) => address.is_loopback(),
                    url::Host::Domain(_) => false,
                }),
            "Mock update server must use a loopback IP address"
        );
        // This transport is compiled only into unit tests. Never follow a fixture
        // redirect or allow HTTP requests to any other origin (including ports).
        let client = Client::builder()
            .no_proxy()
            .redirect(http_client::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self { client, mock_http_origin: Some(api_url.origin()), api_url })
    }

    fn request(&self, mut url: Url, accept: &'static str) -> Result<http_client::RequestBuilder> {
        let secure = url.scheme() == "https";
        #[cfg(test)]
        let secure =
            secure || self.mock_http_origin.as_ref().is_some_and(|origin| url.origin() == *origin);
        ensure!(secure, "Update URLs must use HTTPS");
        // Public updates are always anonymous, including asset downloads. Ignore
        // environment tokens and URL credentials.
        let _ = url.set_username("");
        let _ = url.set_password(None);
        Ok(self.client.get(url).header(header::ACCEPT, accept))
    }

    pub fn get_latest_release(&self) -> Result<Release> {
        let url = Url::parse(&format!(
            "{}/repos/mongodb/kingfisher/releases/latest",
            self.api_url.as_str().trim_end_matches('/')
        ))?;
        let request = self.request(url, "application/vnd.github+json")?;
        let response = request.send()?.error_for_status()?;
        let mut body = Vec::new();
        copy_response_limited(response, &mut body, MAX_METADATA_BYTES)?;
        let mut obj = Obj::from_slice(&body)?;
        let tag_name = obj.req_str("tag_name")?;
        let assets =
            obj.req_array("assets")?.into_iter().map(Asset::from_value).collect::<Result<_>>()?;
        let version = SemVer::parse(tag_name.trim_start_matches('v'))?;
        Ok(Release { version, assets })
    }

    pub fn install(
        &self,
        release: &Release,
        replace: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<()> {
        let (name, kind) = platform_archive(std::env::consts::OS, std::env::consts::ARCH)?;
        let asset = release
            .assets
            .iter()
            .find(|asset| asset.name == name)
            .context("No update archive is available for this platform")?;
        let directory = tempfile::tempdir()?;
        let mut archive = tempfile::tempfile_in(directory.path())?;
        let request = self.request(Url::parse(&asset.url)?, "application/octet-stream")?;
        let response = request.send()?.error_for_status()?;
        copy_response_limited(response, &mut archive, MAX_ARCHIVE_BYTES)?;
        archive.rewind()?;
        verify_digest(&mut archive, asset.digest.as_deref())?;
        archive.rewind()?;
        // Do not unpack arbitrary paths, links, or permissions from a release.
        // Only copy the root executable to a filename we control.
        let executable = directory.path().join(kind.executable());
        {
            let mut output = File::create(&executable)?;
            extract_executable(archive, kind, &mut output)?;
            output.flush()?;
        }
        replace(&executable).context("Failed to replace the running executable")?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum ArchiveKind {
    TarGz,
    Zip,
}

impl ArchiveKind {
    fn executable(self) -> &'static str {
        match self {
            Self::TarGz => "kingfisher",
            Self::Zip => "kingfisher.exe",
        }
    }
}

fn platform_archive(os: &str, arch: &str) -> Result<(&'static str, ArchiveKind)> {
    Ok(match (os, arch) {
        ("linux", "x86_64") => ("kingfisher-linux-x64.tgz", ArchiveKind::TarGz),
        ("linux", "aarch64") => ("kingfisher-linux-arm64.tgz", ArchiveKind::TarGz),
        ("macos", "x86_64") => ("kingfisher-darwin-x64.tgz", ArchiveKind::TarGz),
        ("macos", "aarch64") => ("kingfisher-darwin-arm64.tgz", ArchiveKind::TarGz),
        ("windows", "x86_64") => ("kingfisher-windows-x64.zip", ArchiveKind::Zip),
        ("windows", "aarch64") => ("kingfisher-windows-arm64.zip", ArchiveKind::Zip),
        _ => bail!("Self-update is not supported on {os}/{arch}"),
    })
}

fn copy_response_limited(
    mut response: http_client::Response,
    writer: &mut impl Write,
    limit: u64,
) -> Result<u64> {
    let mut written = 0u64;
    while let Some(chunk) = response.chunk()? {
        written = written.saturating_add(chunk.len() as u64);
        ensure!(written <= limit, "Update content exceeds its size limit");
        writer.write_all(&chunk)?;
    }
    Ok(written)
}

fn copy_limited(reader: impl Read, writer: &mut impl Write, limit: u64) -> Result<u64> {
    let length = io::copy(&mut reader.take(limit + 1), writer)?;
    ensure!(length <= limit, "Update content exceeds its size limit");
    Ok(length)
}

fn verify_digest(archive: &mut File, digest: Option<&str>) -> Result<()> {
    // GitHub publishes a SHA-256 digest for every release asset. Without one the
    // archive is authenticated only by TLS, so refuse to install it.
    let digest = digest.context(
        "The update archive has no published SHA-256 digest; download the release manually",
    )?;
    let expected = digest.strip_prefix("sha256:").context("Unsupported update archive digest")?;
    let expected = hex::decode(expected).context("Invalid update archive digest")?;
    ensure!(expected.len() == 32, "Invalid update archive digest length");
    let mut hasher = crypto_hash::Sha256Hasher::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = archive.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    ensure!(hasher.finalize().as_slice() == expected, "Update archive digest mismatch");
    Ok(())
}

fn is_root_executable(path: &Path, name: &str) -> bool {
    // Release tarballs may include a leading ./; never accept another directory,
    // a parent component, or an absolute/Windows-prefixed path.
    path.strip_prefix(".").unwrap_or(path) == Path::new(name)
}

fn extract_executable(reader: File, kind: ArchiveKind, output: &mut impl Write) -> Result<()> {
    match kind {
        ArchiveKind::TarGz => {
            let decoder = flate2::read::GzDecoder::new(reader).take(MAX_EXECUTABLE_BYTES + 1);
            let mut archive = tar::Archive::new(decoder);
            let mut found = false;
            for entry in archive.entries()? {
                let mut entry = entry?;
                if !is_root_executable(entry.path()?.as_ref(), kind.executable()) {
                    continue;
                }
                ensure!(!found, "Update archive contains duplicate executables");
                ensure!(entry.header().entry_type().is_file(), "Update executable is not a file");
                let size = entry.size();
                ensure!(size > 0, "Update executable is empty");
                ensure!(
                    copy_limited(&mut entry, output, MAX_EXECUTABLE_BYTES)? == size,
                    "Update executable is truncated"
                );
                found = true;
            }
            // Finish the gzip stream too, so CRC/truncation failures cannot be
            // hidden behind a valid tar end marker. Bound all decompression,
            // including unrelated files that occur before/after the executable.
            let mut decoder = archive.into_inner();
            io::copy(&mut decoder, &mut io::sink())?;
            ensure!(decoder.limit() > 0, "Update content exceeds its size limit");
            if found {
                return Ok(());
            }
        }
        ArchiveKind::Zip => {
            let mut archive = zip::ZipArchive::new(reader)?;
            let mut found = None;
            for index in 0..archive.len() {
                let entry = archive.by_index(index)?;
                if is_root_executable(Path::new(entry.name()), kind.executable()) {
                    ensure!(found.is_none(), "Update archive contains duplicate executables");
                    found = Some(index);
                }
            }
            if let Some(index) = found {
                let mut entry = archive.by_index(index)?;
                let mode = entry.unix_mode().unwrap_or(0) & 0o170000;
                ensure!(
                    entry.is_file() && (mode == 0 || mode == 0o100000),
                    "Update executable is not a file"
                );
                let size = entry.size();
                ensure!(size > 0, "Update executable is empty");
                ensure!(
                    copy_limited(&mut entry, output, MAX_EXECUTABLE_BYTES)? == size,
                    "Update executable is truncated"
                );
                return Ok(());
            }
        }
    }
    bail!("Update archive does not contain {}", kind.executable())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn tar_bytes(name: &str, kind: tar::EntryType, bytes: &[u8]) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o755);
        header.set_entry_type(kind);
        if kind.is_symlink() {
            header.set_link_name("somewhere").unwrap();
        }
        header.set_cksum();
        archive.append_data(&mut header, name, bytes).unwrap();
        archive.into_inner().unwrap().finish().unwrap()
    }

    fn zip_bytes(name: &str, bytes: &[u8], link: bool) -> Vec<u8> {
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        if link {
            archive.add_symlink(name, "somewhere", options).unwrap();
        } else {
            archive.start_file(name, options).unwrap();
            archive.write_all(bytes).unwrap();
        }
        archive.finish().unwrap().into_inner()
    }

    fn extract(bytes: &[u8], kind: ArchiveKind) -> Result<Vec<u8>> {
        let mut file = tempfile::tempfile()?;
        file.write_all(bytes)?;
        file.rewind()?;
        let mut output = Vec::new();
        extract_executable(file, kind, &mut output)?;
        Ok(output)
    }

    #[test]
    fn extracts_only_regular_root_executables_for_both_platforms() {
        assert_eq!(
            extract(
                &tar_bytes("./kingfisher", tar::EntryType::Regular, b"unix"),
                ArchiveKind::TarGz
            )
            .unwrap(),
            b"unix"
        );
        assert_eq!(
            extract(&zip_bytes("kingfisher.exe", b"windows", false), ArchiveKind::Zip).unwrap(),
            b"windows"
        );
        for name in ["nested/kingfisher", "README.md"] {
            assert!(
                extract(
                    &tar_bytes(name, tar::EntryType::Regular, b"not the binary"),
                    ArchiveKind::TarGz
                )
                .is_err()
            );
        }
        for name in ["../kingfisher.exe", "/kingfisher.exe", "nested/kingfisher.exe"] {
            assert!(extract(&zip_bytes(name, b"not the binary", false), ArchiveKind::Zip).is_err());
        }
    }

    #[test]
    fn rejects_links_empty_files_and_invalid_archives() {
        for (bytes, kind) in [
            (tar_bytes("kingfisher", tar::EntryType::Symlink, b""), ArchiveKind::TarGz),
            (tar_bytes("kingfisher", tar::EntryType::Regular, b""), ArchiveKind::TarGz),
            (zip_bytes("kingfisher.exe", b"", true), ArchiveKind::Zip),
            (zip_bytes("kingfisher.exe", b"", false), ArchiveKind::Zip),
            (b"not gzip".to_vec(), ArchiveKind::TarGz),
            (b"not zip".to_vec(), ArchiveKind::Zip),
        ] {
            assert!(extract(&bytes, kind).is_err());
        }
    }

    #[test]
    fn rejects_duplicate_root_executables() {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        for name in ["kingfisher", "./kingfisher"] {
            let mut header = tar::Header::new_gnu();
            header.set_size(6);
            header.set_mode(0o755);
            header.set_cksum();
            archive.append_data(&mut header, name, &b"binary"[..]).unwrap();
        }
        let bytes = archive.into_inner().unwrap().finish().unwrap();
        assert!(extract(&bytes, ArchiveKind::TarGz).is_err());
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in ["kingfisher.exe", "./kingfisher.exe"] {
            archive.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            archive.write_all(b"binary").unwrap();
        }
        assert!(extract(&archive.finish().unwrap().into_inner(), ArchiveKind::Zip).is_err());
    }

    #[test]
    fn gzip_checksum_failure_is_not_hidden_by_tar_end_marker() {
        let mut bytes = tar_bytes("kingfisher", tar::EntryType::Regular, b"binary");
        let crc_index = bytes.len() - 8;
        bytes[crc_index] ^= 1;
        assert!(extract(&bytes, ArchiveKind::TarGz).is_err());
    }

    #[tokio::test]
    async fn install_downloads_only_matching_archive_and_replaces_only_verified_bytes() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{header, method, path},
        };
        let server = MockServer::start().await;
        let (name, kind) = platform_archive(std::env::consts::OS, std::env::consts::ARCH).unwrap();
        let bytes = match kind {
            ArchiveKind::TarGz => {
                tar_bytes("kingfisher", tar::EntryType::Regular, b"new executable")
            }
            ArchiveKind::Zip => zip_bytes("kingfisher.exe", b"new executable", false),
        };
        Mock::given(method("GET"))
            .and(path("/binary"))
            .and(header("accept", "application/octet-stream"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.clone()))
            .expect(3)
            .mount(&server)
            .await;
        let uri = server.uri();
        let requests = tokio::task::spawn_blocking(move || {
            let updater = Updater::for_mock_server(&uri).unwrap();
            let mut release = Release {
                version: SemVer::new(99, 0, 0),
                assets: vec![
                    Asset {
                        name: "kingfisher-linux-x64.deb".into(),
                        url: format!("{uri}/wrong"),
                        digest: None,
                    },
                    Asset {
                        name: name.into(),
                        url: format!("{uri}/binary"),
                        digest: Some(format!(
                            "sha256:{}",
                            hex::encode(crypto_hash::sha256(&bytes))
                        )),
                    },
                ],
            };
            // The callback stands in for self-replace; never replace a test runner.
            let mut replacements = 0;
            updater
                .install(&release, |path| {
                    assert_eq!(std::fs::read(path).unwrap(), b"new executable");
                    replacements += 1;
                    Ok(())
                })
                .unwrap();
            assert_eq!(replacements, 1);
            let error = updater
                .install(&release, |_| Err(io::Error::from(io::ErrorKind::PermissionDenied)))
                .unwrap_err();
            assert!(error.chain().any(|cause| {
                cause
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
            }));
            release.assets[1].digest = Some(format!("sha256:{}", "00".repeat(32)));
            assert!(
                updater.install(&release, |_| panic!("must not replace unverified bytes")).is_err()
            );
            release.assets.remove(1);
            assert!(
                updater
                    .install(&release, |_| panic!(
                        "must not select a package instead of an archive"
                    ))
                    .is_err()
            );
        })
        .await;
        requests.unwrap();
        // Asset downloads are anonymous too, not just release metadata requests.
        assert!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|request| !request.headers.contains_key("authorization"))
        );
    }

    /// End-to-end check against the real GitHub release: anonymous metadata, the
    /// platform asset name, the published digest, and the archive layout must all
    /// still line up, and the extracted executable must run. The replacement callback
    /// never touches the test binary. Run with `cargo test -- --ignored live_`.
    #[test]
    #[ignore = "requires network access to api.github.com"]
    fn live_latest_release_installs_a_runnable_executable() {
        let updater = Updater::new(None).unwrap();
        let release = updater.get_latest_release().unwrap();
        let expected_version = release.version.to_string();
        let mut ran = false;
        updater
            .install(&release, |path| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
                }
                let output = std::process::Command::new(path).arg("--version").output()?;
                assert!(output.status.success(), "{output:?}");
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(stdout.contains(&expected_version), "{stdout}");
                ran = true;
                Ok(())
            })
            .unwrap();
        assert!(ran);
    }

    #[test]
    fn update_requests_are_always_unauthenticated() {
        for token in ["expired-or-enterprise-token", "invalid\r\nheader"] {
            temp_env::with_vars([("GITHUB_TOKEN", Some(token)), ("GH_TOKEN", Some(token))], || {
                let updater = Updater::new(None).unwrap();
                let urls = [
                    "https://api.github.com/repos/mongodb/kingfisher/releases/latest",
                    "https://api.github.com:8443/binary",
                    "https://example.com/binary",
                ]
                .map(|url| Url::parse(url).unwrap());
                // Construct dummy userinfo without a credential-looking URI in source.
                let mut credentialed_url = Url::parse("https://api.github.com/binary").unwrap();
                credentialed_url.set_username("user").unwrap();
                credentialed_url.set_password(Some("password")).unwrap();
                for url in urls.into_iter().chain([credentialed_url]) {
                    let request =
                        updater.request(url, "application/octet-stream").unwrap().build().unwrap();
                    assert!(!request.headers().contains_key(header::AUTHORIZATION));
                    assert!(request.url().username().is_empty());
                    assert!(request.url().password().is_none());
                }
            });
        }
    }

    #[test]
    fn production_updater_rejects_insecure_urls_before_network_access() {
        for url in ["http://127.0.0.1:1", "ftp://127.0.0.1/archive", "file:///archive"] {
            assert!(Updater::new(Some(url)).is_err(), "accepted insecure API URL: {url}");
        }
        let updater = Updater::new(None).unwrap();
        let url = Url::parse("http://127.0.0.1:1/archive").unwrap();
        assert!(updater.request(url.clone(), "application/octet-stream").is_err());
        // The transport independently enforces HTTPS even if a caller skips request().
        let err = updater.client.get(url).send().expect_err("expected insecure URL rejection");
        assert!(err.is_builder());
    }

    #[test]
    fn mock_transport_is_confined_to_its_loopback_origin() {
        assert!(Updater::for_mock_server("https://127.0.0.1:1").is_err());
        assert!(Updater::for_mock_server("http://192.168.0.1:1").is_err());
        let updater = Updater::for_mock_server("http://127.0.0.1:1").unwrap();
        for url in ["http://127.0.0.1:2/archive", "http://[::1]:1/archive"] {
            assert!(updater.request(Url::parse(url).unwrap(), "application/octet-stream").is_err());
        }
    }

    #[tokio::test]
    async fn insecure_asset_never_downloads_or_replaces_the_executable() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let uri = server.uri();
        tokio::task::spawn_blocking(move || {
            let updater = Updater::new(None).unwrap();
            let (name, _) = platform_archive(std::env::consts::OS, std::env::consts::ARCH).unwrap();
            let release = Release {
                version: SemVer::new(99, 0, 0),
                assets: vec![Asset { name: name.to_owned(), url: uri, digest: None }],
            };
            let error = updater
                .install(&release, |_| panic!("insecure archive must never be installed"))
                .unwrap_err();
            assert!(error.to_string().contains("Update URLs must use HTTPS"), "{error:#}");
        })
        .await
        .unwrap();
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn https_redirect_cannot_downgrade_to_http() -> Result<()> {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let insecure_server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .expect(0)
            .mount(&insecure_server)
            .await;
        let certificate = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        let trust = http_client::Certificate::from_der(certificate.cert.der())?;
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der())
                .into(),
        )?;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let api_url = format!("https://{}", listener.local_addr()?);
        let redirect_url = insecure_server.uri();
        let tls_server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await?;
            let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls)).accept(socket).await?;
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let count = stream.read(&mut buffer).await?;
                ensure!(count > 0 && request.len() < 8192, "Incomplete update request");
                request.extend_from_slice(&buffer[..count]);
            }
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {redirect_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).await?;
            stream.shutdown().await?;
            anyhow::Ok(())
        });
        tokio::task::spawn_blocking(move || {
            let mut updater = Updater::new(Some(&api_url)).unwrap();
            // Keep the production transport policy; trust only the ephemeral test CA.
            updater.client = Updater::client_builder()
                .tls_certs_only([trust])
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let error = updater.get_latest_release().err().expect("HTTP downgrade was accepted");
            assert!(error.downcast_ref::<http_client::Error>().unwrap().is_redirect(), "{error:#}");
        })
        .await?;
        tokio::time::timeout(Duration::from_secs(10), tls_server).await???;
        assert!(insecure_server.received_requests().await.unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn size_limits_apply_even_without_content_length() {
        let mut output = Vec::new();
        assert_eq!(copy_limited(&b"1234"[..], &mut output, 4).unwrap(), 4);
        assert!(copy_limited(&b"12345"[..], &mut Vec::new(), 4).is_err());
    }

    #[test]
    fn published_sha256_is_required_and_checked() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"archive").unwrap();
        let digest = format!("sha256:{}", hex::encode(crypto_hash::sha256(b"archive")));
        file.rewind().unwrap();
        verify_digest(&mut file, Some(&digest)).unwrap();
        for digest in
            ["sha256:00", "sha256:not-hex", "md5:0000", &format!("sha256:{}", "00".repeat(32))]
        {
            file.rewind().unwrap();
            assert!(verify_digest(&mut file, Some(digest)).is_err());
        }
        file.rewind().unwrap();
        assert!(verify_digest(&mut file, None).is_err());
    }

    #[test]
    fn platform_names_exclude_linux_packages_and_other_architectures() {
        for os in ["linux", "macos", "windows"] {
            for arch in ["x86_64", "aarch64"] {
                let (name, kind) = platform_archive(os, arch).unwrap();
                assert!(name.ends_with(if os == "windows" { ".zip" } else { ".tgz" }));
                assert_eq!(kind.executable().ends_with(".exe"), os == "windows");
            }
        }
        assert!(platform_archive("freebsd", "x86_64").is_err());
        assert!(platform_archive("linux", "riscv64").is_err());
    }
}

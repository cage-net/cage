//! Versioned synchronization of a dedicated Gist containing cage-sync.json.

use super::{check_content, http_client, response};
use flate2::{Compression, write::ZlibEncoder};
use reqwest::{Client, RequestBuilder, Url, header};
use serde::Deserialize;
use sha1::{Digest, Sha1};
use std::fmt::Write as _;
use std::{
    collections::BTreeMap,
    io::Write,
    time::{SystemTime, UNIX_EPOCH},
};
const FILE: &str = "cage-sync.json";

pub(super) struct GistClient {
    http: Client,
    token: String,
}

pub(super) struct Snapshot {
    pub gist_id: String,
    pub revision: String,
    pub content: String,
}

#[derive(Deserialize)]
struct Gist {
    id: String,
    public: bool,
    #[serde(default)]
    truncated: bool,
    files: BTreeMap<String, GistFile>,
    #[serde(default)]
    history: Vec<Commit>,
}

#[derive(Deserialize)]
struct GistFile {
    content: Option<String>,
    raw_url: Option<String>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Deserialize)]
struct Commit {
    version: String,
}

impl GistClient {
    pub(super) fn new(token: String) -> Result<Self, String> {
        if token.is_empty()
            || token.len() > 512
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err("Provide a valid GitHub token".into());
        }
        Ok(Self {
            http: http_client()?,
            token,
        })
    }

    pub(super) async fn create(&self, content: &str) -> Result<Snapshot, String> {
        check_content(content)?;
        let url = "https://api.github.com/gists";
        let body = serde_json::json!({
            "description": "Cage Configuration Sync", "public": false, "files": { (FILE): { "content": content } },
        });
        let gist = self.api(self.http.post(url).json(&body)).await?;
        self.read(&gist.id).await
    }

    pub(super) async fn read(&self, id: &str) -> Result<Snapshot, String> {
        check_id(id)?;
        let gist = self
            .api(self.http.get(format!("https://api.github.com/gists/{id}")))
            .await?;
        self.snapshot(gist).await
    }

    pub(super) async fn push(
        &self,
        id: &str,
        expected: &str,
        content: &str,
    ) -> Result<String, String> {
        check_id(id)?;
        check_sha(expected)?;
        check_content(content)?;
        let url = format!("https://api.github.com/gists/{id}/{expected}");
        let revision = self.api(self.http.get(url)).await?;
        if revision.public
            || revision.truncated
            || revision.files.len() != 1
            || !revision.files.contains_key(FILE)
        {
            return Err("Automatic sync requires a secret Gist containing only the Cage configuration".into());
        }
        let base = format!("https://gist.github.com/{id}.git");
        let advertisement = self
            .git(
                self.http
                    .get(format!("{base}/info/refs?service=git-receive-pack")),
            )
            .await?;
        let reference = push_reference(&advertisement, expected)?;
        let (new, request) = push_request(expected, &reference, content.as_bytes())?;
        let report = self
            .git(
                self.http
                    .post(format!("{base}/git-receive-pack"))
                    .header(
                        header::CONTENT_TYPE,
                        "application/x-git-receive-pack-request",
                    )
                    .body(request),
            )
            .await?;
        check_report(&report, &reference)?;
        Ok(new)
    }

    async fn api(&self, request: RequestBuilder) -> Result<Gist, String> {
        let bytes = response(
            request
                .bearer_auth(&self.token)
                .header(header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28"),
        )
        .await?;
        serde_json::from_slice(&bytes).map_err(|_| "Failed to read Gist".into())
    }

    async fn git(&self, request: RequestBuilder) -> Result<Vec<u8>, String> {
        response(request.basic_auth("x-access-token", Some(&self.token))).await
    }

    async fn snapshot(&self, gist: Gist) -> Result<Snapshot, String> {
        check_id(&gist.id)?;
        if gist.public {
            return Err("Select a secret Gist".into());
        }
        let revision = gist
            .history
            .first()
            .map(|commit| commit.version.as_str())
            .ok_or("Failed to read Gist revision")?;
        check_sha(revision)?;
        let file = gist.files.get(FILE).ok_or("Gist does not contain a Cage configuration")?;
        let content = if file.truncated {
            let url = file
                .raw_url
                .as_deref()
                .and_then(|url| Url::parse(url).ok())
                .ok_or("Failed to read raw Gist content")?;
            if url.scheme() != "https"
                || url.host_str() != Some("gist.githubusercontent.com")
                || !url.username().is_empty()
                || url.password().is_some()
                || url.port().is_some()
            {
                return Err("Failed to read raw Gist content".into());
            }
            String::from_utf8(response(self.http.get(url)).await?)
                .map_err(|_| "Failed to read raw Gist content")?
        } else {
            file.content.clone().ok_or("Failed to read Gist content")?
        };
        check_content(&content)?;
        Ok(Snapshot {
            gist_id: gist.id,
            revision: revision.into(),
            content,
        })
    }
}

pub(super) fn gist_id(address: &str) -> Result<String, String> {
    let text = address.trim().trim_end_matches('/');
    if let Ok(url) = Url::parse(text) {
        if url.scheme() != "https"
            || url.host_str() != Some("gist.github.com")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
        {
            return Err("Enter a valid Gist URL".into());
        }
        let id = url
            .path()
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        check_id(id)?;
        return Ok(id.to_ascii_lowercase());
    }
    check_id(text)?;
    Ok(text.to_ascii_lowercase())
}

fn check_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Enter a valid Gist URL".into());
    }
    Ok(())
}

fn check_sha(id: &str) -> Result<(), String> {
    if id.len() != 40 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Failed to read Gist revision".into());
    }
    Ok(())
}
fn packet(write: &mut Vec<u8>, line: &[u8]) {
    write.extend_from_slice(format!("{:04x}", line.len() + 4).as_bytes());
    write.extend_from_slice(line);
}

fn push_request(
    expected: &str,
    reference: &str,
    content: &[u8],
) -> Result<(String, Vec<u8>), String> {
    let (new, pack) = make_pack(expected, content)?;
    let mut request = Vec::with_capacity(pack.len() + 200);
    packet(
        &mut request,
        format!("{expected} {new} {reference}\0report-status\n").as_bytes(),
    );
    request.extend_from_slice(b"0000");
    request.extend(pack);
    Ok((new, request))
}

fn packet_lines(mut bytes: &[u8]) -> Result<Vec<&str>, String> {
    let malformed = "Failed to read Git response from Gist";
    let mut lines = Vec::new();
    while !bytes.is_empty() {
        let header =
            std::str::from_utf8(bytes.get(..4).ok_or(malformed)?).map_err(|_| malformed)?;
        let len = usize::from_str_radix(header, 16).map_err(|_| malformed)?;
        if len == 0 {
            bytes = &bytes[4..];
            continue;
        }
        let payload = bytes.get(4..len).ok_or(malformed)?;
        lines.push(
            std::str::from_utf8(payload)
                .map_err(|_| malformed)?
                .trim_end_matches('\n'),
        );
        bytes = &bytes[len..];
    }
    Ok(lines)
}

fn push_reference(bytes: &[u8], expected: &str) -> Result<String, String> {
    let lines = packet_lines(bytes)?;
    if !lines
        .iter()
        .filter_map(|line| line.split_once('\0'))
        .any(|(_, flags)| {
            flags
                .split_ascii_whitespace()
                .any(|flag| flag == "report-status")
        })
    {
        return Err("Gist does not support safe writes".into());
    }
    let mut branches = lines.iter().filter_map(|line| {
        let (sha, reference) = line.split('\0').next()?.split_once(' ')?;
        reference
            .starts_with("refs/heads/")
            .then_some((sha, reference))
    });
    let (sha, reference) = branches.next().ok_or("Gist branch not found")?;
    if branches.next().is_some() || reference.bytes().any(|byte| !byte.is_ascii_graphic()) {
        return Err("Gist has multiple or invalid branches".into());
    }
    if sha != expected {
        return Err("Gist has changed; resolve remote updates first".into());
    }
    Ok(reference.into())
}

fn check_report(report: &[u8], reference: &str) -> Result<(), String> {
    let lines = packet_lines(report)?;
    if lines.contains(&"unpack ok")
        && lines
            .iter()
            .any(|line| line.strip_prefix("ok ") == Some(reference))
    {
        Ok(())
    } else {
        Err("Gist rejected the update; reload the remote revision".into())
    }
}

fn object_hash(kind: &str, bytes: &[u8]) -> Sha1 {
    let mut hash = Sha1::new();
    hash.update(format!("{kind} {}\0", bytes.len()).as_bytes());
    hash.update(bytes);
    hash
}

fn make_pack(parent: &str, content: &[u8]) -> Result<(String, Vec<u8>), String> {
    let blob = object_hash("blob", content).finalize();
    let mut tree = format!("100644 {FILE}\0").into_bytes();
    tree.extend_from_slice(&blob);
    let tree_id = hex(&object_hash("tree", &tree).finalize());
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Invalid device clock")?
        .as_secs();
    let identity = format!("Cage <profile@cage.invalid> {timestamp} +0000");
    let commit = format!(
        "tree {tree_id}\nparent {parent}\nauthor {identity}\ncommitter {identity}\n\nUpdate Cage profile\n"
    );
    let id = object_hash("commit", commit.as_bytes()).finalize();
    let mut pack = b"PACK\0\0\0\x02\0\0\0\x03".to_vec();
    for (kind, bytes) in [(1, commit.as_bytes()), (2, tree.as_slice()), (3, content)] {
        let mut size = bytes.len();
        let mut byte = (kind << 4) | (size & 15) as u8;
        size >>= 4;
        while size != 0 {
            pack.push(byte | 128);
            byte = (size & 127) as u8;
            size >>= 7;
        }
        pack.push(byte);
        let mut compressor = ZlibEncoder::new(&mut pack, Compression::default());
        compressor.write_all(bytes).map_err(|_| "Failed to pack configuration")?;
        compressor.finish().map_err(|_| "Failed to pack configuration")?;
    }
    let checksum = Sha1::digest(&pack);
    pack.extend_from_slice(&checksum);
    Ok((hex(&id), pack))
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").expect("writing to a string cannot fail");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::Path,
        process::{Command, Stdio},
    };

    fn git(directory: &Path, args: &[&str]) -> Vec<u8> {
        let result = Command::new("git")
            .current_dir(directory)
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        result.stdout
    }

    fn receive(directory: &Path, request: Vec<u8>) -> Vec<u8> {
        let mut git = Command::new("git")
            .current_dir(directory)
            .args(["receive-pack", "--stateless-rpc", "."])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        git.stdin.take().unwrap().write_all(&request).unwrap();
        git.wait_with_output().unwrap().stdout
    }

    #[test]
    fn git_rejects_a_second_write_based_on_the_same_revision() {
        let sandbox = tempfile::tempdir().unwrap();
        let work = sandbox.path();
        git(work, &["init", "-q", "-b", "main"]);
        std::fs::write(work.join(FILE), b"original").unwrap();
        git(work, &["add", FILE]);
        git(
            work,
            &[
                "-c",
                "user.email=test@example.org",
                "-c",
                "user.name=Test",
                "commit",
                "-qm",
                "initial",
            ],
        );
        git(work, &["clone", "--bare", "-q", ".", "remote.git"]);
        let remote = work.join("remote.git");
        let original = String::from_utf8(git(&remote, &["rev-parse", "HEAD"])).unwrap();
        let original = original.trim();
        let advertisement = git(
            &remote,
            &["receive-pack", "--stateless-rpc", "--advertise-refs", "."],
        );
        let reference = push_reference(&advertisement, original).unwrap();

        let (revision, first) = push_request(original, &reference, b"first").unwrap();
        check_report(&receive(&remote, first), &reference).unwrap();
        let (_, stale) = push_request(original, &reference, b"second").unwrap();
        assert!(check_report(&receive(&remote, stale), &reference).is_err());
        assert_eq!(
            String::from_utf8(git(&remote, &["rev-parse", "HEAD"]))
                .unwrap()
                .trim(),
            revision
        );
        assert_eq!(git(&remote, &["show", "HEAD:cage-sync.json"]), b"first");
    }
}

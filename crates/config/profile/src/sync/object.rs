use super::{LIMIT, RemoteFile, RemoteVersion, http_client, https_url, read_bounded, s3};
use crate::SyncTarget;
use reqwest::{Client, Method, RequestBuilder, Url, header};
use sha1::{Digest, Sha1};

enum Access {
    WebDav {
        url: Url,
        username: String,
        password: String,
    },
    S3(s3::Object),
}

pub(super) struct ObjectClient {
    http: Client,
    target: SyncTarget,
    access: Access,
}

impl ObjectClient {
    pub(super) fn new(
        mut target: SyncTarget,
        username: String,
        token: String,
        session_token: Option<String>,
    ) -> Result<Self, String> {
        let access = match &mut target {
            SyncTarget::WebDav { file_url } => {
                let url = https_url(file_url)?;
                if url.path().ends_with('/') {
                    return Err("Enter the full WebDAV file URL".into());
                }
                *file_url = url.to_string();
                Access::WebDav {
                    url,
                    username,
                    password: token,
                }
            }
            SyncTarget::ObjectStorage {
                endpoint,
                bucket,
                key,
                region,
            } => {
                let url = https_url(endpoint)?;
                *endpoint = url.to_string();
                Access::S3(s3::Object::new(
                    url,
                    bucket,
                    key,
                    region,
                    username,
                    token,
                    session_token,
                )?)
            }
            _ => return Err("Unsupported sync source".into()),
        };
        Ok(Self {
            http: http_client()?,
            target,
            access,
        })
    }

    fn request(
        &self,
        method: Method,
        condition: Option<(&'static str, &str)>,
    ) -> Result<RequestBuilder, String> {
        let request = match &self.access {
            Access::WebDav {
                url,
                username,
                password,
            } => {
                let request = self.http.request(method, url.clone());
                if username.is_empty() && password.is_empty() {
                    request
                } else {
                    request.basic_auth(username, Some(password))
                }
            }
            Access::S3(object) => object.request(&self.http, method, condition)?,
        };
        Ok(if let Some((name, value)) = condition {
            request.header(name, value)
        } else {
            request
        })
    }

    pub(super) async fn read(&self) -> Result<Option<RemoteFile>, String> {
        let response = self
            .request(Method::GET, None)?
            .send()
            .await
            .map_err(|_| "Failed to read remote configuration")?;
        match response.status().as_u16() {
            200 => {}
            404 => return Ok(None),
            status => return Err(status_error(status)),
        }
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .and_then(strong_etag)
            .map(str::to_owned);
        let bytes = read_bounded(response, LIMIT).await?;
        let writable = etag.is_some();
        let revision = etag.unwrap_or_else(|| {
            let hash = Sha1::digest(&bytes);
            let digest: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("read-only:{digest}")
        });
        let content = String::from_utf8(bytes).map_err(|_| "Invalid remote configuration")?;
        Ok(Some(RemoteFile {
            version: RemoteVersion {
                target: self.target.clone(),
                remote_revision: revision,
                writable,
            },
            content,
        }))
    }

    pub(super) async fn write(
        &self,
        previous: Option<&RemoteVersion>,
        content: &str,
    ) -> Result<RemoteVersion, String> {
        let condition = match previous {
            Some(version) => (
                "if-match",
                strong_etag(&version.remote_revision).ok_or("This server only supports read-only sync")?,
            ),
            None => ("if-none-match", "*"),
        };
        let response = self
            .request(Method::PUT, Some(condition))?
            .header(header::CONTENT_TYPE, "application/json")
            .body(content.to_owned())
            .send()
            .await
            .map_err(|_| "Failed to upload remote configuration")?;
        if !response.status().is_success() {
            return Err(status_error(response.status().as_u16()));
        }
        let remote = self.read().await?.ok_or("Failed to verify remote revision")?;
        if remote.content != content {
            return Err("Remote configuration has changed; reload it".into());
        }
        Ok(remote.version)
    }
}

fn strong_etag(tag: &str) -> Option<&str> {
    let value = tag.strip_prefix('"')?.strip_suffix('"')?;
    value
        .bytes()
        .all(|byte| (33..=126).contains(&byte) && byte != b'"')
        .then_some(tag)
}

fn status_error(status: u16) -> String {
    match status {
        409 | 412 => "Remote configuration has changed; resolve remote updates first".into(),
        401 | 403 => "Server denied access; check credentials and permissions".into(),
        _ => format!("Sync request failed ({status})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };

    async fn verify_conditions(client: &ObjectClient) {
        assert!(client.read().await.unwrap().is_none());
        let first = client.write(None, "first").await.unwrap();
        assert!(first.writable);
        assert!(client.write(None, "duplicate").await.is_err());
        let second = client.write(Some(&first), "second").await.unwrap();
        assert_ne!(first.remote_revision, second.remote_revision);
        assert!(client.write(Some(&first), "stale").await.is_err());
        assert_eq!(client.read().await.unwrap().unwrap().content, "second");
    }

    #[tokio::test]
    async fn webdav_creates_and_updates_only_with_valid_preconditions() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url: Url = format!(
            "http://{}/profiles/home.json",
            listener.local_addr().unwrap()
        )
        .parse()
        .unwrap();
        let server = thread::spawn(move || {
            let mut current: Option<(String, Vec<u8>)> = None;
            for _ in 0..8 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                assert!(first.contains("/profiles/home.json"));
                let mut headers = std::collections::HashMap::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    let (key, value) = line.split_once(':').unwrap();
                    headers.insert(key.to_ascii_lowercase(), value.trim().to_owned());
                }
                assert_eq!(
                    headers.get("authorization").map(String::as_str),
                    Some("Basic dGVzdDpzZWNyZXQ=")
                );
                let mut input = vec![
                    0;
                    headers
                        .get("content-length")
                        .map_or(0, |value| value.parse().unwrap())
                ];
                reader.read_exact(&mut input).unwrap();
                let (status, etag, body): (&str, _, &[u8]) = if first.starts_with("GET ") {
                    match &current {
                        Some((etag, body)) => ("200 OK", Some(etag.as_str()), body),
                        None => ("404 Not Found", None, &[]),
                    }
                } else {
                    assert!(first.starts_with("PUT "));
                    let condition_matches = match &current {
                        Some((etag, _)) => headers.get("if-match") == Some(etag),
                        None => headers.get("if-none-match").map(String::as_str) == Some("*"),
                    };
                    if condition_matches {
                        let etag = if current.is_none() {
                            "\"first\""
                        } else {
                            "\"second\""
                        };
                        current = Some((etag.to_owned(), input));
                        ("204 No Content", None, &[])
                    } else {
                        ("412 Precondition Failed", None, &[])
                    }
                };
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n",
                    body.len()
                )
                .unwrap();
                if let Some(etag) = etag {
                    write!(stream, "ETag: {etag}\r\n").unwrap();
                }
                stream.write_all(b"\r\n").unwrap();
                stream.write_all(body).unwrap();
            }
        });
        let client = ObjectClient {
            http: http_client().unwrap(),
            target: SyncTarget::WebDav {
                file_url: url.to_string(),
            },
            access: Access::WebDav {
                url,
                username: "test".into(),
                password: "secret".into(),
            },
        };
        verify_conditions(&client).await;
        server.join().unwrap();
    }

    /// Run against a disposable local S3 server using the test credentials below.
    #[tokio::test]
    #[ignore]
    async fn s3_signs_and_enforces_conditional_puts() {
        use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle, actions::CreateBucket};
        let endpoint: Url = std::env::var("CAGE_TEST_S3").unwrap().parse().unwrap();
        assert_eq!(endpoint.host_str(), Some("127.0.0.1"));
        let http = http_client().unwrap();
        let bucket = format!("cage-{}", uuid::Uuid::new_v4().simple());
        let definition = Bucket::new(
            endpoint.clone(),
            UrlStyle::Path,
            bucket.clone(),
            "us-east-1",
        )
        .unwrap();
        let credentials = Credentials::new("cage-test", "cage-test-pass");
        let url = CreateBucket::new(&definition, &credentials).sign(Duration::from_secs(120));
        let status = http.put(url).send().await.unwrap().status();
        assert!(status.is_success(), "{status}");
        let key = "profiles/home café.json";
        let client = ObjectClient {
            http,
            target: SyncTarget::ObjectStorage {
                endpoint: endpoint.to_string(),
                bucket: bucket.clone(),
                key: key.into(),
                region: "us-east-1".into(),
            },
            access: Access::S3(
                s3::Object::new(
                    endpoint,
                    &bucket,
                    key,
                    "us-east-1",
                    "cage-test".into(),
                    "cage-test-pass".into(),
                    None,
                )
                .unwrap(),
            ),
        };
        verify_conditions(&client).await;
    }
}

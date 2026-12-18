use reqwest::{Client, Method, RequestBuilder, Url};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use std::time::Duration;

pub(super) struct Object {
    bucket: Bucket,
    key: String,
    credentials: Credentials,
}

impl Object {
    pub(super) fn new(
        endpoint: Url,
        bucket: &str,
        key: &str,
        region: &str,
        access_key: String,
        secret: String,
        session_token: Option<String>,
    ) -> Result<Self, String> {
        if bucket.is_empty()
            || region.is_empty()
            || key.is_empty()
            || access_key.is_empty()
            || secret.is_empty()
            || !bucket.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte)
            })
            || !region
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("Provide S3 bucket, object key, region, and access credentials".into());
        }
        if key.split('/').any(|segment| matches!(segment, "." | "..")) {
            return Err("S3 object key cannot contain relative path segments".into());
        }
        let bucket = Bucket::new(
            endpoint,
            UrlStyle::Path,
            bucket.to_owned(),
            region.to_owned(),
        )
        .map_err(|_| "Invalid S3 endpoint")?;
        let credentials = match session_token.filter(|value| !value.is_empty()) {
            Some(token) => Credentials::new_with_token(access_key, secret, token),
            None => Credentials::new(access_key, secret),
        };
        Ok(Self {
            bucket,
            credentials,
            key: key.to_owned(),
        })
    }

    pub(super) fn request(
        &self,
        client: &Client,
        method: Method,
        condition: Option<(&'static str, &str)>,
    ) -> Result<RequestBuilder, String> {
        let lifetime = Duration::from_secs(120);
        let url = match method {
            Method::GET => self
                .bucket
                .get_object(Some(&self.credentials), &self.key)
                .sign(lifetime),
            Method::PUT => {
                let mut action = self.bucket.put_object(Some(&self.credentials), &self.key);
                let (name, value) = condition.ok_or("S3 write requires a version precondition")?;
                action.headers_mut().insert(name, value.to_owned());
                action.sign(lifetime)
            }
            _ => return Err("Unsupported S3 operation".into()),
        };
        Ok(client.request(method, url))
    }
}

use crate::{
    DnsProvider, Error, ProviderFuture, Record, RecordData, dns_name, http_client, relative_name,
};
use reqwest::{Client, Method, RequestBuilder, StatusCode, Url};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;

pub struct Cloudflare {
    http: Client,
    token: String,
    pub(crate) api: String,
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    result: Option<T>,
    #[serde(default = "Vec::new")]
    errors: Vec<ApiError>,
}

#[derive(Deserialize)]
struct ApiError {
    code: u64,
}

#[derive(Deserialize)]
struct Identifier {
    id: String,
}

impl Cloudflare {
    pub fn new(token: String) -> Result<Self, Error> {
        Ok(Self {
            http: http_client()?,
            token,
            api: "https://api.cloudflare.com/client/v4".into(),
        })
    }

    async fn send<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T, Error> {
        let response = request.bearer_auth(&self.token).send().await?;
        let status = response.status();
        let decoded = response.json::<Envelope<T>>().await;
        if !status.is_success() {
            return Err(Error::Api(
                status,
                decoded.ok().and_then(|r| r.errors.first().map(|e| e.code)),
            ));
        }
        let envelope = decoded?;
        if !envelope.success {
            return Err(Error::Api(status, envelope.errors.first().map(|e| e.code)));
        }
        envelope.result.ok_or(Error::InvalidResponse)
    }

    async fn zone_id(&self, zone: &str) -> Result<String, Error> {
        let mut url =
            Url::parse(&format!("{}/zones", self.api)).map_err(|_| Error::InvalidResponse)?;
        url.query_pairs_mut().append_pair("name", zone);
        let mut zones: Vec<Identifier> = self.send(self.http.get(url)).await?;
        if zones.len() != 1 {
            return Err(Error::InvalidResponse);
        }
        let id = zones.pop().unwrap().id;
        validate_id(&id)?;
        Ok(id)
    }

    async fn write(&self, zone: &str, id: Option<&str>, record: &Record) -> Result<String, Error> {
        let zone = dns_name(zone)?;
        let name = dns_name(&record.name)?;
        relative_name(&name, &zone)?;
        let (kind, payload) = match &record.data {
            RecordData::A(address) => ("A", json!({ "content": address.to_string() })),
            RecordData::Aaaa(address) => ("AAAA", json!({ "content": address.to_string() })),
            RecordData::Txt(value) => ("TXT", json!({ "content": quote_txt(value) })),
            RecordData::Https {
                priority,
                target,
                parameters,
            } => (
                "HTTPS",
                json!({ "data": { "priority": priority, "target": target, "value": parameters } }),
            ),
        };
        let mut payload = payload;
        payload["type"] = json!(kind);
        payload["name"] = json!(name);
        payload["ttl"] = json!(record.ttl);
        let zone_id = self.zone_id(&zone).await?;
        let base = format!("{}/zones/{zone_id}/dns_records", self.api);
        let (method, url) = match id {
            Some(id) => {
                validate_id(id)?;
                (Method::PUT, format!("{base}/{id}"))
            }
            None => (Method::POST, base),
        };
        let created: Identifier = self
            .send(self.http.request(method, url).json(&payload))
            .await?;
        validate_id(&created.id)?;
        Ok(created.id)
    }
}

fn validate_id(id: &str) -> Result<(), Error> {
    if !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Ok(())
    } else {
        Err(Error::InvalidId)
    }
}

fn quote_txt(value: &str) -> String {
    let mut quoted = String::from("\"");
    for byte in value.bytes() {
        match byte {
            b'"' | b'\\' => {
                quoted.push('\\');
                quoted.push(char::from(byte));
            }
            32..=126 => quoted.push(char::from(byte)),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(quoted, "\\{byte:03}");
            }
        }
    }
    quoted.push('"');
    quoted
}

impl DnsProvider for Cloudflare {
    fn create<'a>(&'a self, zone: &'a str, record: &'a Record) -> ProviderFuture<'a, String> {
        Box::pin(self.write(zone, None, record))
    }

    fn update<'a>(
        &'a self,
        zone: &'a str,
        id: &'a str,
        record: &'a Record,
    ) -> ProviderFuture<'a, ()> {
        Box::pin(async move { self.write(zone, Some(id), record).await.map(|_| ()) })
    }

    fn delete<'a>(&'a self, zone: &'a str, id: &'a str) -> ProviderFuture<'a, ()> {
        Box::pin(async move {
            validate_id(id)?;
            let zone_id = self.zone_id(&dns_name(zone)?).await?;
            let request = self
                .http
                .delete(format!("{}/zones/{zone_id}/dns_records/{id}", self.api));
            match self.send::<Identifier>(request).await {
                Ok(_) | Err(Error::Api(StatusCode::NOT_FOUND, _)) => Ok(()),
                Err(error) => Err(error),
            }
        })
    }
}

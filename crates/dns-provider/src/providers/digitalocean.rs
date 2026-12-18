use crate::{
    DnsProvider, Error, ProviderFuture, Record, RecordData, dns_name, http_client, relative_name,
};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde_json::json;
use std::borrow::Cow;

pub struct DigitalOcean {
    http: Client,
    token: String,
    pub(crate) api: String,
}

#[derive(Deserialize)]
struct RecordResponse {
    domain_record: Identifier,
}

#[derive(Deserialize)]
struct Identifier {
    id: u64,
}

impl DigitalOcean {
    pub fn new(token: String) -> Result<Self, Error> {
        Ok(Self {
            http: http_client()?,
            token,
            api: "https://api.digitalocean.com/v2".into(),
        })
    }

    async fn write(&self, zone: &str, id: Option<&str>, record: &Record) -> Result<String, Error> {
        let zone = dns_name(zone)?;
        let name = dns_name(&record.name)?;
        let name = relative_name(&name, &zone)?;
        let (kind, data) = match &record.data {
            RecordData::A(address) => ("A", Cow::Owned(address.to_string())),
            RecordData::Aaaa(address) => ("AAAA", Cow::Owned(address.to_string())),
            RecordData::Txt(value) => ("TXT", Cow::Borrowed(value.as_str())),
            RecordData::Https { .. } => return Err(Error::UnsupportedType),
        };
        let base = format!("{}/domains/{zone}/records", self.api);
        let (method, url) = match id {
            Some(id) => (Method::PUT, format!("{base}/{}", parse_id(id)?)),
            None => (Method::POST, base),
        };
        let response = self
            .http
            .request(method, url)
            .bearer_auth(&self.token)
            .json(&json!({"type": kind, "name": name, "data": data, "ttl": record.ttl}))
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::Api(status, None));
        }
        let record: RecordResponse = response.json().await?;
        Ok(record.domain_record.id.to_string())
    }
}

fn parse_id(id: &str) -> Result<u64, Error> {
    id.parse().map_err(|_| Error::InvalidId)
}

impl DnsProvider for DigitalOcean {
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
            let zone = dns_name(zone)?;
            let id = parse_id(id)?;
            let status = self
                .http
                .delete(format!("{}/domains/{zone}/records/{id}", self.api))
                .bearer_auth(&self.token)
                .send()
                .await?
                .status();
            if status.is_success() || status == StatusCode::NOT_FOUND {
                Ok(())
            } else {
                Err(Error::Api(status, None))
            }
        })
    }
}

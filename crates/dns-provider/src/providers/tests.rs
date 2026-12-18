use super::{Cloudflare, DigitalOcean};
use crate::{DnsProvider, Record, RecordData};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread::{self, JoinHandle},
};

struct Exchange {
    method: &'static str,
    path: &'static str,
    request: Option<Value>,
    response: Option<Value>,
}

fn api(exchanges: Vec<Exchange>) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        for exchange in exchanges {
            let (mut connection, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut connection);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(
                line.trim_end(),
                format!("{} {} HTTP/1.1", exchange.method, exchange.path)
            );
            let mut length = 0;
            let mut authenticated = false;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                let header = line.trim_end();
                if header.is_empty() {
                    break;
                }
                if let Some((key, value)) = header.split_once(':') {
                    if key.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap();
                    }
                    if key.eq_ignore_ascii_case("authorization") {
                        authenticated = value.trim() == "Bearer test-token";
                    }
                }
            }
            assert!(authenticated);
            if let Some(expected) = exchange.request {
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
            }
            if let Some(response) = exchange.response {
                let body = response.to_string();
                write!(connection, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            } else {
                write!(
                    connection,
                    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        }
    });
    (format!("http://{address}"), task)
}

#[tokio::test]
async fn cloudflare_writes_https_parameters_and_cleans_up_by_record_id() {
    let zone = || Exchange {
        method: "GET",
        path: "/zones?name=example.com",
        request: None,
        response: Some(json!({"success": true, "result": [{"id": "zone-id"}]})),
    };
    let (url, worker) = api(vec![
        zone(),
        Exchange {
            method: "POST",
            path: "/zones/zone-id/dns_records",
            request: Some(json!({
                "name": "example.com", "ttl": 60, "type": "HTTPS",
                "data": {"priority": 1, "target": ".", "value": "alpn=h2 ech=AAA="}
            })),
            response: Some(json!({"success": true, "result": {"id": "created-id"}})),
        },
        zone(),
        Exchange {
            method: "DELETE",
            path: "/zones/zone-id/dns_records/created-id",
            request: None,
            response: Some(json!({"success": true, "result": {"id": "created-id"}})),
        },
    ]);
    let mut provider = Cloudflare::new("test-token".into()).unwrap();
    provider.api = url;
    let record = Record {
        name: "example.com.".into(),
        ttl: 60,
        data: RecordData::Https {
            priority: 1,
            target: ".".into(),
            parameters: "alpn=h2 ech=AAA=".into(),
        },
    };
    let id = provider.create("example.com", &record).await.unwrap();
    provider.delete("example.com", &id).await.unwrap();
    worker.join().unwrap();
}

#[tokio::test]
async fn digitalocean_appends_txt_at_relative_name_and_cleans_up_by_record_id() {
    let (url, worker) = api(vec![
        Exchange {
            method: "POST",
            path: "/domains/example.net/records",
            request: Some(
                json!({"type": "TXT", "name": "_acme-challenge.edge", "data": "proof", "ttl": 60}),
            ),
            response: Some(json!({"domain_record": {"id": 123}})),
        },
        Exchange {
            method: "DELETE",
            path: "/domains/example.net/records/123",
            request: None,
            response: None,
        },
    ]);
    let mut provider = DigitalOcean::new("test-token".into()).unwrap();
    provider.api = url;
    let record = Record {
        name: "_acme-challenge.edge.example.net.".into(),
        ttl: 60,
        data: RecordData::Txt("proof".into()),
    };
    let id = provider.create("example.net", &record).await.unwrap();
    provider.delete("example.net", &id).await.unwrap();
    worker.join().unwrap();
}

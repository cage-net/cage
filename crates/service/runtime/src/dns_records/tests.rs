use super::*;
use dns::records::Source;
use flow::Transport;
use std::sync::Arc;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("dns-records-{}", session::instance_id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn file(&self) -> PathBuf {
        self.0.join("history.sqlite3")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Builds a DNS query when `answer` is `None`, or a response with one A record otherwise.
fn wire(id: u16, name: &str, answer: Option<[u8; 4]>) -> Vec<u8> {
    let mut bytes = id.to_be_bytes().to_vec();
    bytes.extend_from_slice(if answer.is_some() {
        &[0x81, 0x80]
    } else {
        &[0x01, 0x00]
    });
    bytes.extend_from_slice(&[0, 1, 0, u8::from(answer.is_some()), 0, 0, 0, 0]);
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    if let Some(address) = answer {
        bytes.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        bytes.extend_from_slice(&address);
    }
    bytes
}

fn record(time: u64, source: Source, name: &str, answer: Option<[u8; 4]>) -> Record {
    Record {
        time,
        elapsed_ms: answer.map(|_| 12.),
        source,
        encrypted: None,
        transport: Transport::Udp,
        origin: None,
        client: None,
        server: Some("8.8.8.8:53".into()),
        answered_by: None,
        resolver: None,
        outcome: None,
        request: wire(7, name, None),
        response: answer.map(|address| wire(7, name, Some(address))),
        attempts: Vec::new(),
    }
}

fn list(db: &Connection, query: Query) -> Page {
    super::query(db, Request::List { query }, None, 0).unwrap()
}

#[test]
fn records_keep_source_origin_and_full_messages_with_filters_and_paging() {
    let directory = Directory::new();
    let mut db = open(&directory.file()).unwrap();
    let mut observed = record(1_000, Source::Observed, "observed.test", Some([1, 2, 3, 4]));
    observed.origin = Some(Arc::new(outbound::origin::Origin {
        connection: Some(("instance".into(), 42)),
        app_name: "Safari".into(),
        app_identifier: "com.apple.Safari".into(),
        route: "Proxy Node".into(),
        ..Default::default()
    }));
    let mut hijacked = record(2_000, Source::Hijacked, "hijacked.test", None);
    hijacked.outcome = Some(dns::Outcome::Timeout);
    hijacked.attempts = vec![Attempt {
        resolver: "Public DNS".into(),
        protocol: "udp".into(),
        server: Some("1.1.1.1:53".into()),
        outcome: "timeout".into(),
        elapsed_ms: 5000.,
    }];
    let listener = record(3_000, Source::Listener, "listener.test", None);
    write_batch(&mut db, &[observed, hijacked, listener], 3).unwrap();

    let page = list(&db, Query::default());
    assert_eq!(page.dropped, 0, "dropped count is supplied by caller");
    let names: Vec<_> = page.items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(
        names,
        ["listener.test.", "hijacked.test.", "observed.test."]
    );
    // A query that receives no answer before the session closes must not be reported as successful.
    assert_eq!(page.items[0].outcome, "noResponse");

    let observed = &page.items[2];
    assert_eq!(observed.outcome, "answer");
    assert_eq!(observed.answers, ["A 1.2.3.4"]);
    assert_eq!(observed.route.as_deref(), Some("Proxy Node"));
    assert_eq!(observed.connection_id.as_deref(), Some("42"));

    let failed = list(
        &db,
        Query {
            failed: Some(true),
            ..Default::default()
        },
    );
    assert_eq!(failed.items.len(), 2);
    let hijacked = list(
        &db,
        Query {
            source: Some(Source::Hijacked),
            ..Default::default()
        },
    );
    assert_eq!(hijacked.items.len(), 1);
    assert_eq!(hijacked.items[0].outcome, "timeout");
    let by_answer = list(
        &db,
        Query {
            search: Some("1.2.3.4".into()),
            ..Default::default()
        },
    );
    assert_eq!(by_answer.items[0].name, "observed.test.");
    let by_app = list(
        &db,
        Query {
            application: Some("com.apple.Safari".into()),
            ..Default::default()
        },
    );
    assert_eq!(by_app.items.len(), 1);

    let first = list(
        &db,
        Query {
            limit: Some(2),
            ..Default::default()
        },
    );
    let second = list(
        &db,
        Query {
            limit: Some(2),
            before: first.next,
            ..Default::default()
        },
    );
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.next, None);

    let id = hijacked.items[0].id;
    let detail = super::query(&db, Request::Detail { id }, None, 0)
        .unwrap()
        .detail
        .unwrap();
    assert_eq!(detail.attempts[0].server.as_deref(), Some("1.1.1.1:53"));
    assert!(detail.response.is_none());
    assert_eq!(detail.request.unwrap().questions[0].kind, "A");
    assert_eq!(detail.request_wire, hex(&wire(7, "hijacked.test", None)));

    clear(&mut db).unwrap();
    assert!(list(&db, Query::default()).items.is_empty());
}

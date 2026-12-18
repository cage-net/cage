//! Frames omitted by Quinn's qlog are available under its send/recv tracing spans.
use std::{
    fmt::Debug,
    fs::File,
    io::{BufWriter, Write},
    path::Path,
    sync::Mutex,
    time::Instant,
};

use anyhow::{Context as _, Result};
use quinn::{QlogConfig, QlogStream};
use serde_json::{Map, Value, json};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id},
    subscriber::DefaultGuard,
};
use tracing_subscriber::{
    Layer, Registry,
    layer::{Context, SubscriberExt},
    registry::LookupSpan,
};

#[derive(Default)]
struct Fields(Map<String, Value>);

impl Visit for Fields {
    fn record_u64(&mut self, f: &Field, v: u64) {
        self.0.insert(f.name().into(), v.into());
    }
    fn record_bool(&mut self, f: &Field, v: bool) {
        self.0.insert(f.name().into(), v.into());
    }
    fn record_str(&mut self, f: &Field, v: &str) {
        self.0.insert(f.name().into(), v.into());
    }
    fn record_debug(&mut self, f: &Field, v: &dyn Debug) {
        self.record_str(f, &format!("{v:?}"));
    }
}

struct Packet(Value);
struct Timeline {
    start: Instant,
    output: Mutex<BufWriter<File>>,
}

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Timeline {
    fn enabled(&self, m: &Metadata<'_>, _: Context<'_, S>) -> bool {
        if m.is_span() {
            return m.target().starts_with("quinn_proto::connection")
                && matches!(m.name(), "send" | "recv");
        }
        matches!(
            m.target(),
            "taut_wan_app" | "quinn_proto::connection" | "quinn_proto::connection::streams::state"
        )
    }

    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut fields = Fields::default();
        attrs.record(&mut fields);
        let mut packet = fields.0;
        packet.insert("dir".into(), attrs.metadata().name().into());
        ctx.span(id)
            .unwrap()
            .extensions_mut()
            .insert(Packet(packet.into()));
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let t_us = self.start.elapsed().as_micros();
        let mut fields = Fields::default();
        event.record(&mut fields);
        let mut row = fields.0;
        let msg = row
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let kind = match msg {
            _ if event.metadata().target() == "taut_wan_app" => "app",
            "STREAM" | "got stream frame" => "stream",
            "PTO fired" => {
                super::PTO_EVENTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                "pto"
            }
            s if s.starts_with("packets lost: ") => "loss_batch",
            s if s.starts_with("got frame Ack(") || s.starts_with("ACK ArrayRangeSet(") => "ack",
            _ => return,
        };
        row.insert("kind".into(), kind.into());
        row.insert("t_us".into(), json!(t_us));
        if let Some(span) = ctx.event_span(event) {
            if let Some(packet) = span.extensions().get::<Packet>() {
                row.insert("packet".into(), packet.0.clone());
            }
        }
        writeln!(self.output.lock().unwrap(), "{}", Value::Object(row)).expect("write WAN trace");
    }
}

#[cfg(target_os = "linux")]
fn mono_us() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000
}

pub(super) fn install(role: &str, cert: &Path) -> Result<(DefaultGuard, QlogStream)> {
    #[cfg(not(target_os = "linux"))]
    anyhow::bail!("the private WAN timeline requires Linux CLOCK_MONOTONIC");
    #[cfg(target_os = "linux")]
    {
        let mut output = BufWriter::new(File::create(
            cert.with_file_name(format!("{role}.events.jsonl")),
        )?);
        let before = mono_us();
        let start = Instant::now();
        let after = mono_us();
        writeln!(
            output,
            "{}",
            json!({"kind":"clock","clock":"CLOCK_MONOTONIC","role":role,
            "origin_us":before + (after-before)/2, "bracket_us":after-before})
        )?;
        let mut qlog = QlogConfig::default();
        qlog.start_time(start)
            .writer(Box::new(BufWriter::new(File::create(
                cert.with_file_name(format!("{role}.qlog")),
            )?)));
        let stream = qlog.into_stream().context("could not open Quinn qlog")?;
        let guard = tracing::subscriber::set_default(Registry::default().with(Timeline {
            start,
            output: Mutex::new(output),
        }));
        Ok((guard, stream))
    }
}

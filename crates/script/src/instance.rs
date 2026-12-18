//! Single QuickJS runtime: loads a script and invokes `match`.

use std::cell::Cell;
use std::ptr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use flow::{
    DomainSource, FlowDescriptor, InboundProtocol, InterfaceType, TagValue, Tags, Transport,
};
use geo::GeoData;
use rquickjs::context::EvalOptions;
use rquickjs::object::Property;
use rquickjs::{Context, Ctx, Exception, Function, Object, Persistent, Runtime, Value};

use crate::{Error, Limits, Source};

const FILENAME: &str = "script.js";

thread_local! {
    /// Geo data available to the current call; valid only during [`Instance::call`].
    static GEO: Cell<*const GeoData> = const { Cell::new(ptr::null()) };
}

/// Sets [`GEO`] for the duration of a call and restores it on drop.
struct GeoScope(*const GeoData);

impl GeoScope {
    fn enter(geo: Option<&GeoData>) -> Self {
        let pointer = geo.map_or(ptr::null(), ptr::from_ref);
        Self(GEO.with(|cell| cell.replace(pointer)))
    }
}

impl Drop for GeoScope {
    fn drop(&mut self) {
        GEO.with(|cell| cell.set(self.0));
    }
}

fn with_geo<R>(f: impl FnOnce(Option<&GeoData>) -> R) -> R {
    // SAFETY: The pointer is non-null only while `GeoScope` is alive, and the referenced data outlives that scope.
    GEO.with(|cell| f(unsafe { cell.get().as_ref() }))
}

pub(crate) struct Instance {
    // Fields are dropped in declaration order: function handles must be released before the context and runtime.
    function: Persistent<Function<'static>>,
    freeze: Persistent<Function<'static>>,
    context: Context,
    _runtime: Runtime,
    deadline: Rc<Cell<Option<Instant>>>,
    interrupted: Rc<Cell<bool>>,
    timeout: Duration,
}

impl Instance {
    pub(crate) fn call_dns(
        &self,
        domain: &str,
        record_type: &str,
        geo: Option<&GeoData>,
    ) -> Result<bool, Error> {
        let _geo = GeoScope::enter(geo);
        self.deadline.set(Some(Instant::now() + self.timeout));
        let result = self.context.with(|ctx| {
            let call = || -> rquickjs::Result<Value> {
                let function = self.function.clone().restore(&ctx)?;
                let query = Object::new(ctx.clone())?;
                query.set("domain", domain)?;
                query.set("type", record_type)?;
                function.call((query,))
            };
            let value = call().map_err(|error| script_error(&ctx, error, &self.interrupted))?;
            value
                .as_bool()
                .ok_or_else(|| Error::InvalidResult(value.type_name().into()))
        });
        self.deadline.set(None);
        result
    }

    pub(crate) fn new(source: &Source, limits: &Limits) -> Result<Self, Error> {
        let runtime = Runtime::new().map_err(|_| Error::OutOfMemory)?;
        runtime.set_memory_limit(limits.memory);
        runtime.set_max_stack_size(limits.stack);

        let deadline = Rc::new(Cell::new(None::<Instant>));
        let interrupted = Rc::new(Cell::new(false));
        {
            let deadline = deadline.clone();
            let interrupted = interrupted.clone();
            runtime.set_interrupt_handler(Some(Box::new(move || {
                let expired = deadline.get().is_some_and(|at| Instant::now() >= at);
                if expired {
                    interrupted.set(true);
                }
                expired
            })));
        }

        let context = Context::full(&runtime).map_err(|_| Error::OutOfMemory)?;
        deadline.set(Some(Instant::now() + limits.load_timeout));
        let (function, freeze) = context.with(|ctx| {
            let fail = |error| script_error(&ctx, error, &interrupted);
            let freeze = ctx.eval::<Function, _>("Object.freeze").map_err(fail)?;
            install_helpers(&ctx, source).map_err(fail)?;
            let mut options = EvalOptions::default();
            options.global = true;
            options.strict = true;
            options.filename = Some(FILENAME.into());
            ctx.eval_with_options::<(), _>(source.code.as_str(), options)
                .map_err(fail)?;
            let function: Value = ctx.globals().get("match").map_err(fail)?;
            let function = function.into_function().ok_or(Error::MissingMatch)?;
            Ok((Persistent::save(&ctx, function), Persistent::save(&ctx, freeze)))
        })?;
        deadline.set(None);

        Ok(Self {
            function,
            freeze,
            context,
            _runtime: runtime,
            deadline,
            interrupted,
            timeout: limits.call_timeout,
        })
    }

    pub(crate) fn call(
        &self,
        flow: &FlowDescriptor,
        geo: Option<&GeoData>,
        tags: &Tags,
    ) -> Result<bool, Error> {
        let _geo = GeoScope::enter(geo);
        self.deadline.set(Some(Instant::now() + self.timeout));
        let result = self.context.with(|ctx| {
            let call = || -> rquickjs::Result<Value> {
                let function = self.function.clone().restore(&ctx)?;
                let freeze = self.freeze.clone().restore(&ctx)?;
                let object = flow_object(&ctx, flow)?;
                let js_tags = Object::new(ctx.clone())?;
                js_tags.set_prototype(None)?;
                for (key, value) in tags {
                    match value {
                        TagValue::Bool(value) => js_tags.set(key.as_str(), *value)?,
                        TagValue::String(value) => js_tags.set(key.as_str(), value.as_str())?,
                    }
                }
                let js_tags: Object = freeze.call((js_tags,))?;
                object.prop("tags", Property::from(js_tags).enumerable())?;
                function.call((object,))
            };
            let value = call().map_err(|error| script_error(&ctx, error, &self.interrupted))?;
            value
                .as_bool()
                .ok_or_else(|| Error::InvalidResult(value.type_name().into()))
        });
        self.deadline.set(None);
        result
    }
}

/// Registers `geoip(ip)` and `geosite(domain, code)`. Only declared geo data may be queried.
fn install_helpers(ctx: &Ctx<'_>, source: &Source) -> rquickjs::Result<()> {
    let globals = ctx.globals();
    let declared = source.geoip;
    globals.set(
        "geoip",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'_>, ip: String| -> rquickjs::Result<Option<String>> {
                if !declared {
                    return Err(Exception::throw_message(
                        &ctx,
                        "geoip must be declared in the script configuration",
                    ));
                }
                let Ok(ip) = ip.trim().parse() else {
                    return Ok(None);
                };
                Ok(with_geo(|geo| geo.and_then(|geo| geo.country(ip)))
                    .map(|code| code.to_ascii_uppercase()))
            },
        )?,
    )?;
    let sites = source.geosite.clone();
    globals.set(
        "geosite",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'_>, domain: String, code: String| -> rquickjs::Result<bool> {
                let code = code.to_ascii_uppercase();
                if !sites.contains(&code) {
                    return Err(Exception::throw_message(
                        &ctx,
                        &format!("geosite category {code} must be declared in the rule set"),
                    ));
                }
                Ok(with_geo(|geo| {
                    geo.is_some_and(|geo| geo.site_matches(&code, &domain))
                }))
            },
        )?,
    )?;
    Ok(())
}

fn script_error(ctx: &Ctx<'_>, error: rquickjs::Error, interrupted: &Cell<bool>) -> Error {
    if interrupted.replace(false) {
        // Interrupt exceptions cannot be caught by scripts; drain it so it does not leak into the next call.
        let _ = ctx.catch();
        return Error::Timeout;
    }
    match error {
        rquickjs::Error::Allocation => Error::OutOfMemory,
        rquickjs::Error::Exception => {
            let thrown = ctx.catch();
            let Some(exception) = thrown.as_exception() else {
                return Error::Script(match thrown.as_string() {
                    Some(text) => text.to_string().unwrap_or_default(),
                    None => format!("script threw {}", thrown.type_name()),
                });
            };
            let message = exception.message().unwrap_or_default();
            if message == "out of memory" {
                return Error::OutOfMemory;
            }
            match exception.stack().as_deref().and_then(line_of) {
                Some(line) => Error::Script(format!("line {line}: {message}")),
                None => Error::Script(message),
            }
        }
        other => Error::Script(other.to_string()),
    }
}

/// Extracts the line number of the first script frame from a stack trace.
fn line_of(stack: &str) -> Option<u32> {
    let (_, rest) = stack.split_once(&format!("{FILENAME}:"))?;
    let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}

fn flow_object<'js>(ctx: &Ctx<'js>, flow: &FlowDescriptor) -> rquickjs::Result<Object<'js>> {
    let object = Object::new(ctx.clone())?;
    object.set(
        "transport",
        match flow.transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        },
    )?;
    let endpoint = |host: &str, port: u16| -> rquickjs::Result<Object<'js>> {
        let endpoint = Object::new(ctx.clone())?;
        endpoint.set("host", host)?;
        endpoint.set("port", port)?;
        Ok(endpoint)
    };
    object.set(
        "destination",
        endpoint(&flow.destination.host, flow.destination.port)?,
    )?;
    if let Some(source) = &flow.source {
        object.set("source", endpoint(&source.host, source.port)?)?;
    }
    object.set("domain", flow.domain.as_deref())?;
    object.set("domainSource", flow.domain_source.map(domain_source))?;
    object.set("protocol", flow.protocol.map(|protocol| protocol.name()))?;

    if let Some(app) = &flow.application {
        let value = Object::new(ctx.clone())?;
        value.set("bundleId", app.bundle_id.as_deref())?;
        value.set("ownerBundleId", app.owner_bundle_id.as_deref())?;
        value.set("executable", app.executable.as_deref())?;
        value.set("signingId", app.signing_id.as_deref())?;
        value.set("pid", app.pid)?;
        value.set("uid", app.uid)?;
        value.set("ancestors", app.ancestors.clone())?;
        object.set("app", value)?;
    }

    let network = Object::new(ctx.clone())?;
    network.set("interface", flow.network.interface.as_deref())?;
    network.set(
        "interfaceType",
        flow.network.interface_type.map(interface_type),
    )?;
    network.set("service", flow.network.service.as_deref())?;
    object.set("network", network)?;

    if let Some(inbound) = &flow.inbound {
        let value = Object::new(ctx.clone())?;
        value.set("name", inbound.name.as_str())?;
        value.set("protocol", inbound_protocol(inbound.proto))?;
        value.set("port", inbound.port)?;
        object.set("inbound", value)?;
    }
    Ok(object)
}

fn domain_source(source: DomainSource) -> &'static str {
    match source {
        DomainSource::System => "system",
        DomainSource::Sni => "sni",
        DomainSource::Http => "http",
        DomainSource::Dns => "dns",
        DomainSource::Inbound => "inbound",
        DomainSource::FakeIp => "fakeIp",
    }
}

fn interface_type(kind: InterfaceType) -> &'static str {
    match kind {
        InterfaceType::Wifi => "wifi",
        InterfaceType::Wired => "wired",
        InterfaceType::Cellular => "cellular",
        InterfaceType::Virtual => "virtual",
    }
}

fn inbound_protocol(protocol: InboundProtocol) -> &'static str {
    match protocol {
        InboundProtocol::Hysteria2 => "hysteria2",
        InboundProtocol::Trojan => "trojan",
        InboundProtocol::AnyTls => "anytls",
        InboundProtocol::CageCable => "cage-cable",
        InboundProtocol::CageWire => "cage-wire",
        InboundProtocol::Tuic => "tuic",
        InboundProtocol::Vless => "vless",
        InboundProtocol::Socks5 => "socks5",
        InboundProtocol::Http => "http",
        InboundProtocol::Transparent => "transparent",
        InboundProtocol::Tun => "tun",
    }
}

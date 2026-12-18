//! Embedded WebUI static assets; unknown paths fall back to the entry page for client-side routing.
use crate::{Body, error};
use bytes::Bytes;
use http::{Response, StatusCode, header};
use http_body_util::{BodyExt, Full};

include!(concat!(env!("OUT_DIR"), "/assets.rs"));

pub(crate) fn serve(path: &str) -> Response<Body> {
    if !cfg!(feature = "webui") {
        return error(StatusCode::NOT_FOUND, &engine::feature_disabled("webui"));
    }
    let find = |route: &str| FILES.iter().find(|(name, _)| *name == route);
    let Some((name, content)) = find(path).or_else(|| find("/index.html")) else {
        return error(StatusCode::NOT_FOUND, "WebUI assets are missing");
    };
    let kind = match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript",
        Some("css") => "text/css",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    };
    // Built asset filenames include content hashes and can be cached immutably; the entry page is always revalidated.
    let cache = if name.starts_with("/assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Response::builder()
        .header(header::CONTENT_TYPE, kind)
        .header(header::CACHE_CONTROL, cache)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Full::new(Bytes::from_static(content)).boxed())
        .unwrap()
}

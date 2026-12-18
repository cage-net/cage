use super::{Body, Controller, empty, error_coded, extension_origin, host_name, json};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use runtime::management_auth::{LoginError, ManagementAuth, SESSION_TTL};
use serde::Deserialize;
use std::{net::IpAddr, sync::Arc, time::Duration};

const COOKIE: &str = "__Host-cage-management";
const LAN_COOKIE: &str = "cage-lan-management";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    password: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum LocalPairingRequest {
    Start { digest: [u8; 32] },
    Status { id: String },
}

#[derive(Clone)]
pub(super) enum Access {
    Browser(String),
    Device(String),
}

impl Access {
    pub(super) fn from_headers(headers: &HeaderMap, lan_http: bool) -> Option<Self> {
        if headers.contains_key(header::AUTHORIZATION) {
            let bearer = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
            let (scheme, token) = bearer.split_once(' ')?;
            return (scheme.eq_ignore_ascii_case("Bearer") && token.len() == 43)
                .then(|| Self::Device(token.to_owned()));
        }
        session_token(headers, if lan_http { LAN_COOKIE } else { COOKIE })
            .map(|token| Self::Browser(token.to_owned()))
    }

    pub(super) fn valid(&self, auth: &ManagementAuth, host: &str) -> bool {
        match self {
            Self::Browser(token) => auth.session_valid(token, host),
            Self::Device(token) => auth.device_valid(token, host),
        }
    }
}

fn session_token<'a>(headers: &'a HeaderMap, cookie: &str) -> Option<&'a str> {
    let mut matches = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter_map(|(name, value)| (name == cookie).then_some(value));
    let token = matches.next()?;
    (token.len() == 43 && matches.next().is_none()).then_some(token)
}

pub(super) fn same_origin(headers: &HeaderMap, host: &str, lan_http: bool) -> bool {
    let Some((scheme, authority)) = headers
        .get(header::ORIGIN)
        .and_then(|header| header.to_str().ok())
        .and_then(|origin| origin.split_once("://"))
    else {
        return false;
    };
    if !authority.eq_ignore_ascii_case(host) {
        return false;
    }
    if lan_http {
        return scheme == "http";
    }
    let name = host_name(host);
    scheme == "https"
        || (scheme == "http"
            && (name.eq_ignore_ascii_case("localhost")
                || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())))
}

pub(super) async fn route(
    controller: Arc<Controller>,
    request: Request<Incoming>,
    api: &str,
    host: String,
    access: Option<Access>,
    lan_http: bool,
) -> Response<Body> {
    let auth = controller.management_auth();
    let local_pairing = !lan_http && controller.supports_local_pairing()
        && host_name(&host).parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    match (request.method(), api) {
        (&Method::GET, "auth/session") => json(&serde_json::json!({
            "configured": auth.configured(),
            "lanHttp": lan_http,
            "localPairing": local_pairing,
            "authenticated": access.is_some_and(|access| access.valid(auth, &host)),
        })),
        (&Method::POST, "auth/local-pairing") if local_pairing => {
            let Some(origin) = extension_origin(request.headers()).map(str::to_owned) else {
                return error_coded(StatusCode::FORBIDDEN, "auth.extensionRequired", "Connect from the Cage browser extension.");
            };
            if request.headers().get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
                != Some("application/json")
            {
                return error_coded(StatusCode::UNSUPPORTED_MEDIA_TYPE, "auth.invalidPairingFormat", "Invalid authorization request format.");
            }
            let Ok(Ok(body)) = tokio::time::timeout(
                Duration::from_secs(5),
                Limited::new(request.into_body(), 1024).collect(),
            ).await else {
                return error_coded(StatusCode::BAD_REQUEST, "auth.invalidPairingRequest", "Invalid authorization request.");
            };
            match serde_json::from_slice(&body.to_bytes()) {
                Ok(LocalPairingRequest::Start { digest }) => match auth.start_local_pairing(digest, &host, &origin) {
                    Ok(prompt) => json(&prompt),
                    Err(LoginError::TryLater) => error_coded(StatusCode::TOO_MANY_REQUESTS, "auth.tooManyAttempts", "Too many attempts. Try again later."),
                    Err(_) => error_coded(StatusCode::SERVICE_UNAVAILABLE, "auth.pairingStartFailed", "Unable to start authorization right now."),
                },
                Ok(LocalPairingRequest::Status { id }) => json(&serde_json::json!({
                    "status": auth.local_pairing_status(&id, &host, &origin),
                })),
                Err(_) => error_coded(StatusCode::BAD_REQUEST, "auth.invalidPairingRequest", "Invalid authorization request."),
            }
        }
        (&Method::POST, "auth/logout") => {
            if let Some(Access::Browser(token)) = access {
                auth.logout(&token, &host);
            }
            set_cookie(empty(), "", 0, lan_http)
        }
        (&Method::DELETE, "auth/device") => {
            let Some(Access::Device(token)) = access else {
                return error_coded(StatusCode::UNAUTHORIZED, "auth.deviceExpired", "Device authorization has expired.");
            };
            if !auth.device_valid(&token, &host) {
                return error_coded(StatusCode::UNAUTHORIZED, "auth.deviceExpired", "Device authorization has expired.");
            }
            match tokio::task::spawn_blocking(move || {
                controller.management_auth().revoke_device(&token, &host)
            })
            .await
            {
                Ok(Ok(())) => empty(),
                _ => error_coded(StatusCode::SERVICE_UNAVAILABLE, "auth.deviceRevokeFailed", "Unable to revoke device authorization right now."),
            }
        }
        (&Method::POST, "auth/login" | "auth/device") => {
            let device = api == "auth/device";
            if device
                && request
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|h| h.to_str().ok())
                    != Some("application/json")
            {
                return error_coded(StatusCode::UNSUPPORTED_MEDIA_TYPE, "auth.invalidLoginFormat", "Invalid sign-in request format.");
            }
            let Ok(Ok(body)) = tokio::time::timeout(
                Duration::from_secs(5),
                Limited::new(request.into_body(), 8192).collect(),
            )
            .await
            else {
                return error_coded(StatusCode::BAD_REQUEST, "auth.invalidLoginRequest", "Invalid sign-in request.");
            };
            let Ok(Login { password }) = serde_json::from_slice(&body.to_bytes()) else {
                return error_coded(StatusCode::BAD_REQUEST, "auth.invalidLoginRequest", "Invalid sign-in request.");
            };
            let result = tokio::task::spawn_blocking(move || {
                let auth = controller.management_auth();
                if device {
                    return auth.authorize_device(&password, &host);
                }
                let new_token = auth.login(&password, &host)?;
                if let Some(Access::Browser(token)) = access {
                    auth.logout(&token, &host);
                }
                Ok(new_token)
            })
            .await;
            match result {
                Ok(Ok(token)) if device => json(&serde_json::json!({ "token": token })),
                Ok(Ok(token)) => set_cookie(empty(), &token, SESSION_TTL.as_secs(), lan_http),
                Ok(Err(LoginError::Unconfigured)) => {
                    error_coded(StatusCode::FORBIDDEN, "auth.passwordNotConfigured", "Set a management password on the managed device first.")
                }
                Ok(Err(LoginError::InvalidPassword)) => {
                    error_coded(StatusCode::UNAUTHORIZED, "auth.wrongPassword", "Incorrect management password.")
                }
                Ok(Err(LoginError::TryLater)) => error_coded(StatusCode::TOO_MANY_REQUESTS, "auth.tooManyAttempts", "Too many attempts. Try again later."),
                _ => error_coded(StatusCode::SERVICE_UNAVAILABLE, "auth.loginUnavailable", "Unable to sign in right now. Try again later."),
            }
        }
        _ => error_coded(StatusCode::NOT_FOUND, "service.notFound", "Resource not found."),
    }
}

fn set_cookie(
    mut response: Response<Body>,
    token: &str,
    max_age: u64,
    lan_http: bool,
) -> Response<Body> {
    let (name, path, secure) = if lan_http {
        (LAN_COOKIE, "/api/v1/", "")
    } else {
        (COOKIE, "/", "; Secure")
    };
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{name}={token}; Path={path}; Max-Age={max_age}{secure}; HttpOnly; SameSite=Strict"
        ))
        .unwrap(),
    );
    response
}

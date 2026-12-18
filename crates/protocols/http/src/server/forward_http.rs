//! Forward plain HTTP requests from multiplexed H2/H3 proxies over the host's TCP inbound path.
use super::fallback::{self, H2RecvBody, H3RecvBody};
use super::forward::{Context, finish_h3, response, response_with_body_boundary};
use bytes::Bytes;
use http::{Request, Response, StatusCode, header, request::Parts};
use inbound::Completion;
use tokio::io::DuplexStream;

async fn connect(parts: &Parts, ctx: &Context<'_>) -> Result<DuplexStream, Box<Response<()>>> {
    let authority = parts
        .uri
        .authority()
        .ok_or_else(|| Box::new(response(StatusCode::BAD_REQUEST)))?;
    let absolute = parts.uri.to_string();
    let path = parts.uri.path_and_query().map_or("/", |path| path.as_str());
    let uuid = ctx.authenticate(&parts.headers, &parts.method, &[&absolute, path])?;
    if inbound::users::authorize_uuid(&uuid).is_err() {
        return Err(Box::new(response(StatusCode::FORBIDDEN)));
    }
    let target = crate::parse_authority(authority.as_str(), Some(80))
        .map_err(|_| Box::new(response(StatusCode::BAD_REQUEST)))?;
    ctx.connect(uuid, target, Completion::Response)
        .await
        .map_err(|status| Box::new(response(status)))
}

fn make_request<B>(parts: Parts, body: B) -> Result<Request<B>, StatusCode> {
    let authority = parts
        .uri
        .authority()
        .ok_or(StatusCode::BAD_REQUEST)?
        .as_str()
        .to_owned();
    let mut request = fallback::http1_request(parts, body, Some(&authority))?;
    request
        .headers_mut()
        .insert(header::CONNECTION, http::HeaderValue::from_static("close"));
    Ok(request)
}

pub(crate) async fn h2(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    ctx: Context<'_>,
) {
    let (parts, recv) = request.into_parts();
    let upstream = match connect(&parts, &ctx).await {
        Ok(upstream) => upstream,
        Err(error) => {
            let _ = respond.send_response(response_with_body_boundary(*error), true);
            return;
        }
    };
    let forwarded = match make_request(parts, H2RecvBody::new(recv)) {
        Ok(request) => fallback::send_http1(hyper_util::rt::TokioIo::new(upstream), request).await,
        Err(status) => Err(status),
    };
    fallback::relay_h2(respond, forwarded).await;
}

pub(crate) async fn h3<S>(
    request: Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    ctx: Context<'_>,
) where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + Unpin + 'static,
    S::SendStream: Send + 'static,
{
    let (parts, _) = request.into_parts();
    let upstream = match connect(&parts, &ctx).await {
        Ok(upstream) => upstream,
        Err(error) => {
            finish_h3(&mut stream, *error).await;
            return;
        }
    };
    let (send, recv) = stream.split();
    let body = H3RecvBody::new(&parts, recv);
    let forwarded = match make_request(parts, body) {
        Ok(request) => fallback::send_http1(hyper_util::rt::TokioIo::new(upstream), request).await,
        Err(status) => Err(status),
    };
    fallback::relay_h3(send, forwarded).await;
}

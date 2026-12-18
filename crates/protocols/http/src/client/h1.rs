use super::{Client, response_auth, response_error};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use outbound::{BoxStream, Error, Exit};
use tokio::io::AsyncWriteExt;
use transport::TlsClient;

pub(super) async fn connect(
    client: &Client,
    authority: &str,
    exit: Exit,
    tls: Option<&TlsClient>,
) -> Result<BoxStream, Error> {
    let mut auth = client.auth.header(exit, authority)?;
    for attempt in 0..2 {
        // A proxy may close a connection after sending a 407 response.
        let mut stream = client.open_tcp(exit, tls).await?;
        let (status, headers) = outbound::timing::measure(
            "http-connect",
            request(&mut stream, authority, auth.as_ref()),
        )
        .await?;
        if status.is_success() {
            return Ok(stream);
        }
        if attempt == 0 {
            auth = Some(response_auth(
                &client.auth,
                exit,
                authority,
                status,
                &headers,
            )?);
        } else {
            client.auth.rejected(exit, status);
            return Err(response_error(status));
        }
    }
    unreachable!("both request attempts returned a result")
}

async fn request(
    stream: &mut BoxStream,
    authority: &str,
    auth: Option<&HeaderValue>,
) -> Result<(StatusCode, HeaderMap), Error> {
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
    if let Some(auth) = auth {
        request.extend_from_slice(b"Proxy-Authorization: ");
        request.extend_from_slice(auth.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    stream.write_all(&request).await.map_err(Error::Connect)?;
    stream.flush().await.map_err(Error::Connect)?;
    for _ in 0..8 {
        let head = crate::read_header(stream, None)
            .await
            .map_err(Error::Connect)?;
        let mut fields = [httparse::EMPTY_HEADER; 128];
        let mut response = httparse::Response::new(&mut fields);
        let invalid_response = || Error::Protocol("invalid HTTP proxy response".into());
        if !response
            .parse(&head)
            .map_err(|_| invalid_response())?
            .is_complete()
        {
            return Err(invalid_response());
        }
        let status = response
            .code
            .and_then(|value| StatusCode::from_u16(value).ok())
            .ok_or_else(invalid_response)?;
        if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
            continue;
        }
        let mut headers = HeaderMap::new();
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            for field in response.headers {
                if field.name.eq_ignore_ascii_case("proxy-authenticate") {
                    let value = HeaderValue::from_bytes(field.value).map_err(super::protocol)?;
                    headers.append(header::PROXY_AUTHENTICATE, value);
                }
            }
        }
        return Ok((status, headers));
    }
    Err(Error::Protocol("too many interim HTTP proxy responses".into()))
}

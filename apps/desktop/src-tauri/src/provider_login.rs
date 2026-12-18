use oauth2::{CsrfToken, PkceCodeChallenge};
use reqwest::Url;
use runtime_api::providers::{DeviceCredential, Request};
use serde::Deserialize;
use std::{sync::Mutex, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

#[derive(Default)]
pub struct PendingLogin(Mutex<Option<(String, oneshot::Sender<()>)>>);

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    code_challenge_methods_supported: Vec<String>,
    authorization_response_iss_parameter_supported: bool,
}

fn checked_url(raw: &str) -> Result<Url, String> {
    if !subscription::discovery::is_safe_endpoint_url(raw) {
        return Err(crate::l10n::text("providerLogin.endpointScheme"));
    }
    let url = Url::parse(raw).map_err(|_| crate::l10n::text("providerLogin.invalidUrl"))?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(crate::l10n::text("providerLogin.invalidUrl"));
    }
    Ok(url)
}

#[tauri::command]
pub async fn provider_sign_in(
    window: tauri::WebviewWindow,
    state: crate::BackendState<'_>,
    pending: tauri::State<'_, PendingLogin>,
    attempt: String,
    issuer: String,
    client_id: String,
    resource: String,
) -> Result<String, String> {
    if window.label() != "main" {
        return Err(crate::l10n::text("providerLogin.failed"));
    }
    let (cancel, cancelled) = oneshot::channel();
    *pending.0.lock().unwrap() = Some((attempt.clone(), cancel));
    let result = tokio::select! {
        _ = cancelled => Err(crate::l10n::text("providerLogin.cancelled")),
        result = tokio::time::timeout(Duration::from_secs(300), sign_in(
            issuer, client_id, resource, |url| {
                open::that_detached(url.as_str()).map_err(|_| crate::l10n::text("common.browserOpenFailed"))
            }
        )) => result.map_err(|_| crate::l10n::text("providerLogin.timeout")).and_then(|result| result),
    };
    {
        let mut login = pending.0.lock().unwrap();
        if login.as_ref().is_some_and(|(id, _)| id == &attempt) {
            *login = None;
        }
    }
    let credential = result?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    crate::blocking(state, {
        let id = id.clone();
        move |backend| {
            let response = backend.providers(Request::StoreCredential { id, credential })?;
            let _: serde_json::Value = runtime::measurement::decode(response)?;
            Ok(())
        }
    })
    .await?;
    Ok(id)
}

#[tauri::command]
pub fn cancel_provider_sign_in(pending: tauri::State<'_, PendingLogin>, attempt: String) {
    let mut current = pending.0.lock().unwrap();
    if current.as_ref().is_some_and(|(id, _)| id == &attempt) {
        if let Some((_, cancel)) = current.take() {
            let _ = cancel.send(());
        }
    }
}

async fn sign_in(
    issuer: String,
    client_id: String,
    resource: String,
    open_browser: impl FnOnce(&Url) -> Result<(), String>,
) -> Result<DeviceCredential, String> {
    let mut discovery = checked_url(&issuer)?;
    if discovery.query().is_some() || client_id.is_empty() || client_id.len() > 512 {
        return Err(crate::l10n::text("providerLogin.invalidMetadata"));
    }
    let resource_url = checked_url(&resource)?;
    let secure = discovery.scheme() == "https";
    let suffix = discovery.path().trim_end_matches('/');
    discovery.set_path(&format!("/.well-known/oauth-authorization-server{suffix}"));
    let http = runtime::providers::http_client()?;
    let response = http
        .get(discovery)
        .send()
        .await
        .map_err(|_| crate::l10n::text("providerLogin.metadataReadFailed"))?;
    if !response.status().is_success() {
        return Err(crate::l10n::text("providerLogin.metadataReadFailed"));
    }
    let metadata: Metadata = response
        .json()
        .await
        .map_err(|_| crate::l10n::text("providerLogin.invalidMetadata"))?;
    if metadata.issuer != issuer
        || !metadata
            .code_challenge_methods_supported
            .iter()
            .any(|method| method == "S256")
    {
        return Err(crate::l10n::text("providerLogin.metadataMismatch"));
    }
    if !metadata.authorization_response_iss_parameter_supported {
        return Err(crate::l10n::text("providerLogin.issuerCheckUnsupported"));
    }
    let mut authorization = checked_url(&metadata.authorization_endpoint)?;
    let token_endpoint = checked_url(&metadata.token_endpoint)?;
    if secure
        && [&authorization, &token_endpoint, &resource_url]
            .iter()
            .any(|url| url.scheme() != "https")
    {
        return Err(crate::l10n::text("providerLogin.securityDowngrade"));
    }

    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(_) => TcpListener::bind("[::1]:0")
            .await
            .map_err(|_| crate::l10n::text("providerLogin.callbackFailed"))?,
    };
    let local = listener
        .local_addr()
        .map_err(|_| crate::l10n::text("providerLogin.callbackFailed"))?;
    let redirect_uri = format!("http://{local}/oauth/callback");
    let state = CsrfToken::new_random();
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    authorization.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", client_id.as_str()),
        ("redirect_uri", redirect_uri.as_str()),
        ("scope", "nodes:read"),
        ("resource", resource.as_str()),
        ("state", state.secret().as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    open_browser(&authorization)?;
    let code = receive_code(listener, &redirect_uri, state.secret(), &issuer).await?;

    let response = http
        .post(&metadata.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", &client_id),
            ("redirect_uri", &redirect_uri),
            ("code", &code),
            ("code_verifier", verifier.secret()),
        ])
        .send()
        .await
        .map_err(|_| crate::l10n::text("providerLogin.tokenConnectFailed"))?;
    if !response.status().is_success() {
        return Err(crate::l10n::text("providerLogin.authorizationRejected"));
    }
    let token: runtime::providers::TokenResponse = response
        .json()
        .await
        .map_err(|_| crate::l10n::text("providerLogin.invalidToken"))?;
    let mut credential = DeviceCredential {
        client_id,
        token_endpoint: metadata.token_endpoint,
        resource,
        access_token: String::new(),
        refresh_token: String::new(),
        expires_at: 0,
    };
    token.update(&mut credential)?;
    if credential.refresh_token.is_empty() {
        return Err(crate::l10n::text("providerLogin.missingRefreshToken"));
    }
    Ok(credential)
}

async fn request_path(socket: &mut TcpStream) -> Option<String> {
    let mut received = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let count = socket.read(&mut buffer).await.ok()?;
        if count == 0 || received.len() + count > 8192 {
            return None;
        }
        received.extend_from_slice(&buffer[..count]);
        if received.windows(4).any(|value| value == b"\r\n\r\n") {
            break;
        }
    }
    let mut parts = std::str::from_utf8(&received)
        .ok()?
        .lines()
        .next()?
        .split(' ');
    (parts.next()? == "GET")
        .then(|| parts.next().map(str::to_owned))
        .flatten()
}

fn callback_result(
    request: &str,
    redirect: &str,
    state: &str,
    issuer: &str,
) -> Option<Result<String, String>> {
    let (path, query) = request.split_once('?')?;
    if path != "/oauth/callback" {
        return None;
    }
    let url = Url::parse(&format!("{redirect}?{query}")).ok()?;
    let parameter = |name: &str| {
        let mut values = url.query_pairs().filter(|(key, _)| key == name);
        let (_, value) = values.next()?;
        values.next().is_none().then(|| value.into_owned())
    };
    if parameter("state").as_deref() != Some(state) {
        return None;
    }
    if parameter("iss").as_deref() != Some(issuer) {
        return None;
    }
    if parameter("error").is_some() {
        return Some(Err(crate::l10n::text("providerLogin.deviceDenied")));
    }
    parameter("code").filter(|code| !code.is_empty()).map(Ok)
}

async fn receive_code(
    listener: TcpListener,
    redirect: &str,
    state: &str,
    issuer: &str,
) -> Result<String, String> {
    loop {
        let (mut socket, _) = listener
            .accept()
            .await
            .map_err(|_| crate::l10n::text("providerLogin.callbackFailed"))?;
        let path = tokio::time::timeout(Duration::from_secs(2), request_path(&mut socket))
            .await
            .ok()
            .flatten();
        let callback = path
            .as_deref()
            .and_then(|path| callback_result(path, redirect, state, issuer));
        let (status, message_key) = match &callback {
            Some(Ok(_)) => ("200 OK", "providerLogin.callbackSuccessPage"),
            Some(Err(_)) => ("200 OK", "providerLogin.callbackDeniedPage"),
            None => ("400 Bad Request", "providerLogin.callbackMismatchPage"),
        };
        let message = crate::l10n::text(message_key);
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{message}",
            message.len(),
        );
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            socket.write_all(response.as_bytes()),
        )
        .await;
        if let Some(result) = callback {
            return result;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runtime::{Action, Controller, Request as ControlRequest};
    use serde_json::{Value, json};
    use std::sync::Arc;

    struct TestKey(String);

    impl Drop for TestKey {
        fn drop(&mut self) {
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            if let Ok(entry) = keyring::Entry::new("rs.cage.provider-oauth", &self.0) {
                let _ = entry.delete_credential();
            }
        }
    }

    #[test]
    fn loopback_callback_must_match_the_pending_authorization() {
        let redirect = "http://127.0.0.1:45521/oauth/callback";
        let issuer = "https://mast.example";
        assert!(
            callback_result(
                "/oauth/callback?state=s&iss=https%3A%2F%2Fmast.example&code=one",
                redirect,
                "s",
                issuer,
            )
            .is_some()
        );
        for invalid in [
            "/wrong?state=s&iss=https%3A%2F%2Fmast.example&code=one",
            "/oauth/callback?state=other&iss=https%3A%2F%2Fmast.example&code=one",
            "/oauth/callback?state=s&iss=https%3A%2F%2Fother.example&code=one",
            "/oauth/callback?state=s&code=one",
            "/oauth/callback?state=s&iss=https%3A%2F%2Fmast.example&code=one&code=two",
        ] {
            assert!(callback_result(invalid, redirect, "s", issuer).is_none());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires an isolated self-hosted Mast and the local system credential store"]
    async fn mast_device_login() {
        let origin = std::env::var("MAST_OAUTH_E2E_ORIGIN").unwrap();
        let admin_key = std::env::var("MAST_OAUTH_E2E_ADMIN").unwrap();
        let mast_database = std::env::var("MAST_OAUTH_E2E_DB").unwrap();
        let http = runtime::providers::http_client().unwrap();
        let user: Value = http
            .post(format!("{origin}/api/v1/admin/users"))
            .bearer_auth(&admin_key)
            .json(&json!({"name":"OAuth integration"}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let user_endpoint = format!(
            "{origin}/api/v1/admin/users/{}",
            user["user"]["id"].as_str().unwrap()
        );
        let invitation: Value = http
            .post(format!("{user_endpoint}/device-invitations"))
            .bearer_auth(&admin_key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let node = format!("oauth-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        http.post(format!("{origin}/api/v1/admin/nodes"))
            .bearer_auth(&admin_key)
            .json(&json!({"id": node, "name":"OAuth integration node", "region":"TW", "domain":"node.example.com"}))
            .send().await.unwrap().error_for_status().unwrap();
        http.put(format!("{origin}/api/v1/admin/nodes/{node}/inbounds"))
            .bearer_auth(&admin_key)
            .json(&json!({"inbounds":[{"kind":"cage-cable","name":"cable","listenPort":443}]}))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();

        let discovery: subscription::DiscoveryDocument = http
            .get(format!("{origin}/.well-known/cage-provider.json"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let auth = discovery.capabilities.auth.unwrap();
        let resource = discovery.capabilities.nodes.unwrap().endpoint;
        let credential = tokio::time::timeout(
            Duration::from_secs(15),
            sign_in(
                auth.authorization_server.unwrap(),
                auth.client_id.unwrap(),
                resource.clone(),
                |url| {
                    let url = url.clone();
                    let http = http.clone();
                    let origin = origin.clone();
                    let invitation = invitation["token"].as_str().unwrap().to_owned();
                    tokio::spawn(async move {
                        let page = http
                            .get(url.clone())
                            .send()
                            .await
                            .unwrap()
                            .text()
                            .await
                            .unwrap();
                    assert!(page.contains("登录 Mast") && page.contains("使用设备邀请码"));
                        let mut form: Vec<_> = url.query_pairs().into_owned().collect();
                        form.extend([
                            ("invitation".into(), invitation),
                            ("name".into(), "Cage integration".into()),
                        ]);
                        let approval = http
                            .post(format!("{origin}/oauth/authorize"))
                            .header("Origin", origin)
                            .form(&form)
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(approval.status(), 303);
                        let callback = approval.headers()["Location"].to_str().unwrap();
                        assert!(
                            http.get(callback)
                                .send()
                                .await
                                .unwrap()
                                .status()
                                .is_success()
                        );
                    });
                    Ok(())
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();

        let old_access = credential.access_token.clone();
        let old_refresh = credential.refresh_token.clone();
        let key = TestKey(uuid::Uuid::new_v4().simple().to_string());
        let path = tempfile::tempdir().unwrap();
        let controller =
            Controller::new(path.path().to_owned(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
        let call = |action| {
            let response = controller.handle(ControlRequest {
                protocol_version: runtime::PROTOCOL_VERSION,
                request_id: uuid::Uuid::new_v4().to_string(),
                action,
            });
            assert!(response.error.is_none(), "{:?}", response.error);
            response
        };
        call(Action::Providers {
            request: Request::StoreCredential {
                id: key.0.clone(),
                credential,
            },
        });
        let config: engine::ProxyConfig = serde_json::from_value(json!({
            "rules":["MATCH,DIRECT"],
            "provider":{"sources":[{"id":"mast","name":"Mast","url":resource,
                "oauthCredentialId":key.0,"updateIntervalHours":0}]},
        }))
        .unwrap();
        let update = || -> runtime::providers::Snapshot {
            let response = call(Action::Providers {
                request: Request::Update { id: "mast".into() },
            });
            let mut snapshots: Vec<runtime::providers::Snapshot> =
                serde_json::from_str(&response.answer.unwrap()).unwrap();
            snapshots.remove(0)
        };
        tokio::task::block_in_place(|| {
            call(Action::Apply {
                config,
                expected_revision: 0,
            });
            let snapshot = update();
            assert!(snapshot.error.is_none(), "{:?}", snapshot.error);
            assert!(!snapshot.resources.proxies.is_empty());
            let expired = std::process::Command::new("bun")
                .arg("-e")
                .arg("import {Database} from 'bun:sqlite'; new Database(process.argv[1]).run(\"UPDATE device_tokens SET expires_at = 0 WHERE kind = 'access'\")")
                .arg(&mast_database)
                .status().unwrap();
            assert!(expired.success());
            let snapshot = update();
            assert!(snapshot.error.is_none(), "{:?}", snapshot.error);
            #[cfg(target_os = "linux")]
            let stored = std::fs::read_to_string(
                path.path().join("provider-credentials").join(format!("{}.json", key.0)),
            ).unwrap();
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            let stored = keyring::Entry::new("rs.cage.provider-oauth", &key.0)
                .unwrap().get_password().unwrap();
            let rotated: DeviceCredential = serde_json::from_str(&stored).unwrap();
            assert!(rotated.access_token != old_access && rotated.refresh_token != old_refresh);
        });
        let list: Value = http
            .get(format!("{user_endpoint}/devices"))
            .bearer_auth(&admin_key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let device = list["devices"][0]["id"].as_str().unwrap();
        http.delete(format!("{user_endpoint}/devices/{device}"))
            .bearer_auth(&admin_key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        tokio::task::block_in_place(|| {
            let snapshot = update();
            assert_eq!(snapshot.error_code.as_deref(), Some("token_revoked"));
            assert!(!snapshot.resources.proxies.is_empty());
            let saved = call(Action::Status);
            assert!(saved.error.is_none());
        });
    }
}

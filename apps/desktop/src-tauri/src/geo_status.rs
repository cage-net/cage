use crate::{Backend, BackendState, blocking};
use runtime::providers::{
    Request,
    geo_query::{Cache, FileStatus, IpInfo, Status},
};
use std::{
    net::IpAddr,
    sync::{LazyLock, Mutex},
};

#[derive(Clone, Copy, Default)]
struct Selection {
    ip: bool,
    site: bool,
    asn: bool,
}

#[derive(Default)]
struct DesktopGeo {
    local: Cache,
    service: Option<Selection>,
}

static GEO: LazyLock<Mutex<DesktopGeo>> = LazyLock::new(Mutex::default);

pub(crate) fn invalidate() {
    *GEO.lock().unwrap() = DesktopGeo::default();
}

// A configured provider takes precedence over a local import, which in turn
// takes precedence over the built-in download source. Never expose file paths.
fn select(local: &mut Option<FileStatus>, remote: Option<FileStatus>) -> bool {
    let Some(file) = remote else { return false };
    if local.as_ref().is_some_and(|l| {
        l.valid && (!file.valid || (l.source == "local" && file.source == "default"))
    }) {
        return false;
    }
    *local = Some(file);
    true
}

fn refresh(backend: &dyn Backend) -> Result<Status, String> {
    // The system service owns its database directory. Only request metadata
    // and lookup results, never grant access to the service's state directory.
    let remote = backend
        .providers(Request::GeoStatus)
        .and_then(runtime::measurement::decode::<Status>);
    let files = backend
        .saved_config()
        .ok()
        .flatten()
        .map(|config| engine::providers::geo_data_files(&config))
        .transpose()?
        .unwrap_or_default();
    let mut geo = GEO.lock().unwrap();
    geo.local.refresh(files);
    let mut status = geo.local.status.clone();
    let remote = match remote {
        Ok(status) => status,
        Err(error) if status == Status::default() => return Err(error),
        Err(_) => Status::default(),
    };
    geo.service = Some(Selection {
        ip: select(&mut status.ip, remote.ip),
        site: select(&mut status.site, remote.site),
        asn: select(&mut status.asn, remote.asn),
    });
    Ok(status)
}

fn selection(backend: &dyn Backend) -> Result<Selection, String> {
    if let Some(selection) = GEO.lock().unwrap().service {
        return Ok(selection);
    }
    refresh(backend)?;
    Ok(GEO.lock().unwrap().service.unwrap_or_default())
}

#[tauri::command]
pub(crate) async fn geo_data_status(state: BackendState<'_>) -> Result<Status, String> {
    blocking(state, |backend| refresh(backend)).await
}

#[tauri::command]
pub(crate) async fn list_geosite_categories(
    state: BackendState<'_>,
) -> Result<Vec<String>, String> {
    blocking(state, |backend| {
        if selection(backend)?.site {
            return runtime::measurement::decode(backend.providers(Request::GeoSites)?);
        }
        GEO.lock().unwrap().local.sites()
    })
    .await
}

fn lookup(backend: &dyn Backend, ips: Vec<IpAddr>) -> Result<Vec<IpInfo>, String> {
    let selected = selection(backend)?;
    if !selected.ip && !selected.asn {
        return GEO.lock().unwrap().local.lookup(&ips);
    }
    let mut results: Vec<IpInfo> =
        runtime::measurement::decode(backend.providers(Request::GeoLookup { ips: ips.clone() })?)?;
    if results.len() != ips.len() {
        return Err("Incomplete geo lookup response".into());
    }
    let mut geo = GEO.lock().unwrap();
    let local = &mut geo.local;
    let local_ip = !selected.ip && local.status.ip.as_ref().is_some_and(|file| file.valid);
    let local_asn = !selected.asn && local.status.asn.as_ref().is_some_and(|file| file.valid);
    if local_ip || local_asn {
        for (result, extra) in results.iter_mut().zip(local.lookup(&ips)?) {
            if local_ip {
                result.country = extra.country;
            }
            if local_asn {
                result.asn = extra.asn;
                result.organization = extra.organization;
                result.network = extra.network.or(result.network.take());
            } else if result.network.is_none() {
                result.network = extra.network;
            }
        }
    }
    Ok(results)
}

#[tauri::command]
pub(crate) async fn ip_info_batch(
    state: BackendState<'_>,
    ips: Vec<IpAddr>,
) -> Result<Vec<IpInfo>, String> {
    blocking(state, move |backend| lookup(backend, ips)).await
}

#[tauri::command]
pub(crate) async fn ip_info(state: BackendState<'_>, ip: IpAddr) -> Result<IpInfo, String> {
    blocking(state, move |backend| {
        Ok(lookup(backend, vec![ip])?.remove(0))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    #[ignore = "requires a running Windows service with GeoIP and GeoSite installed"]
    fn desktop_reads_installed_service_geo_without_a_local_copy() {
        let directory = tempfile::tempdir().unwrap();
        let bridge = crate::bridge::Bridge::with_paths(
            directory.path().to_owned(),
            directory.path().to_owned(),
        )
        .unwrap();
        let status = refresh(bridge.as_ref()).unwrap();
        assert!(status.ip.unwrap().valid && status.site.unwrap().valid);
        let selected = selection(bridge.as_ref()).unwrap();
        assert!(selected.ip && selected.site);
        let ips = vec!["8.8.8.8".parse().unwrap(), "127.0.0.1".parse().unwrap()];
        let result = lookup(bridge.as_ref(), ips).unwrap();
        assert!(result[0].country.is_some());
        assert!(result[1].lan);
        let sites: Vec<String> =
            runtime::measurement::decode(bridge.providers(Request::GeoSites).unwrap()).unwrap();
        assert!(!sites.is_empty());
    }

    #[test]
    fn service_files_are_visible_without_local_copies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geosite.dat");
        let mut files = geo::DataFiles::default();
        files.set(geo::DataFile::Site, path.clone());
        let mut service = Cache::default();
        service.refresh(files.clone());
        assert!(service.status.site.is_none());
        std::fs::write(&path, b"invalid").unwrap();
        service.refresh(files.clone());
        assert!(!service.status.site.as_ref().unwrap().valid);
        std::fs::write(&path, b"\x0a\x04\x0a\x02CN").unwrap();
        service.refresh(files);
        let wire = serde_json::to_value(&service.status).unwrap();
        assert!(wire["site"].get("path").is_none());
        assert_eq!(wire["site"]["bytes"], 6);
        let remote: Status = serde_json::from_value(wire).unwrap();
        let mut app = Status::default();
        assert!(select(&mut app.site, remote.site));
        assert!(app.site.unwrap().valid);
        assert_eq!(service.sites().unwrap(), ["CN"]);
    }
}

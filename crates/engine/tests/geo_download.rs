use engine::{
    ProxyConfig,
    providers::{FetchOutcome, GeoRefresh, prepare_geo_with},
};
use std::io::Write;
use tempfile::NamedTempFile;

#[tokio::test]
async fn manual_download_checks_unused_sources_and_preserves_existing_files() {
    let root = tempfile::tempdir().unwrap();
    geo::set_data_directory(root.path().to_owned());
    let config: ProxyConfig = serde_json::from_str("{}").unwrap();
    let local = root.path().join("geoip.mmdb");
    std::fs::write(&local, b"local").unwrap();

    let changed = prepare_geo_with(&config, None, GeoRefresh::All, async |source, _, dir, _| {
        assert_eq!(source.id, "geosite");
        let mut body = NamedTempFile::new_in(dir).unwrap();
        body.write_all(b"\x0a\x04\x0a\x02CN").unwrap();
        Ok(FetchOutcome::Modified {
            body,
            headers: vec![("etag".into(), "v1".into())],
            via: "test".into(),
        })
    })
    .await
    .unwrap();
    assert!(changed);
    assert_eq!(geo::site_categories().unwrap(), ["CN"]);

    let error = prepare_geo_with(
        &config,
        None,
        GeoRefresh::All,
        async |source, _, dir, etag| {
            assert_eq!(source.id, "geosite");
            assert_eq!(etag, Some("v1"));
            Ok(FetchOutcome::Modified {
                body: NamedTempFile::new_in(dir).unwrap(),
                headers: vec![],
                via: "test".into(),
            })
        },
    )
    .await
    .unwrap_err();
    assert!(error.contains("geosite.dat"));
    assert_eq!(geo::site_categories().unwrap(), ["CN"]);
    assert_eq!(std::fs::read(local).unwrap(), b"local");
}

//! Provider definitions, resource composition, and downloads.
mod compose;
mod download;
mod geo_data;
mod model;
#[cfg(test)]
mod tests;

pub(crate) use compose::compose_with_missing;
pub use compose::{compose, node_identity};
pub use download::{
    FetchError, FetchOutcome, download, fetch, fetch_conditional, fetch_detailed, fetch_initial, fetch_url,
};
pub(crate) use model::validate_update;
pub use model::{Provider, ProviderFormat, ProviderUpdate, Resources};
pub use geo_data::{GeoRefresh, geo_cache_status, geo_data_files, prepare_geo, prepare_geo_with};
pub use download::fetch_geo;

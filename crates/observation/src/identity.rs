/// Immutable attribution fixed at connection establishment; contains no server addresses or credentials.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct QualityIdentity {
    pub id: String,
    pub revision: String,
    pub name: String,
    pub protocol: String,
    pub core_version: String,
}

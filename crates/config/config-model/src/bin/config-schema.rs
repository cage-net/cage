//! Run from the repository root: cargo run -p config-model --bin config-schema > config.schema.json
fn main() {
    print!("{}", config_model::v1::schema_json());
}

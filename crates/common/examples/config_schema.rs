//! Writes `schemas/config.schema.json`:
//! `cargo run -p ruddi-common --features schema --example config_schema`

fn main() -> std::io::Result<()> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas");
    std::fs::create_dir_all(dir)?;
    std::fs::write(
        format!("{dir}/config.schema.json"),
        ruddi_common::schema::text(),
    )
}

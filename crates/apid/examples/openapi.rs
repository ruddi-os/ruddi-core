//! Writes `openapi/openapi.json` from the types of the API.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../openapi/openapi.json");
    std::fs::write(path, ruddi_apid::openapi::document()?)?;
    Ok(())
}

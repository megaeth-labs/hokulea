//! Fixture loading shared by the integration tests (see `fixtures/README.md`).

pub fn fixture<T: serde::de::DeserializeOwned>(name: &str) -> T {
    serde_json::from_value(fixture_json(name)).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

pub fn fixture_json(name: &str) -> serde_json::Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let json = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_slice(&json).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

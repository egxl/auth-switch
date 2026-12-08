pub mod adapter;
pub mod installation;
pub mod migrate;
pub mod oauth;
pub mod session;
pub mod settings;
pub mod storage;
pub mod token;
pub mod usage;

fn env_value(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.trim().is_empty())
}

fn read_optional(path: &std::path::Path) -> auth_switch_core::error::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

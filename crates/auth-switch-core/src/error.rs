use thiserror::Error;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML parsing error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("TOML serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("HTTP request error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("vault error: {0}")]
    Vault(String),

    #[error("invalid passphrase or corrupted bundle")]
    InvalidBundleOrPassphrase,

    #[error("account not found: {0}")]
    AccountNotFound(String),

    #[error("ambiguous selector '{0}': matches multiple accounts")]
    AmbiguousSelector(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),

    #[error("external command '{cmd}' failed: {message}")]
    CommandFailed { cmd: String, message: String },

    #[error("OAuth refresh rejected: {0}")]
    OAuthRejected(String),

    #[error("provider error: {0}")]
    Provider(String),
}

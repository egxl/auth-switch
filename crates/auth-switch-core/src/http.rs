use std::time::Duration;

use crate::error::Result;
use crate::proxy::resolve_system_proxy;

pub fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(concat!("auth-switch/", env!("CARGO_PKG_VERSION")));

    let resolved = resolve_system_proxy();
    if let Some(proxy_url) = resolved.proxy_url {
        if let Ok(mut proxy) = reqwest::Proxy::all(&proxy_url) {
            if let Some(no_proxy) = resolved.no_proxy {
                proxy = proxy.no_proxy(reqwest::NoProxy::from_string(&no_proxy));
            }
            builder = builder.proxy(proxy);
        }
    }

    Ok(builder.build()?)
}

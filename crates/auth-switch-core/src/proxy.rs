use std::env;

#[derive(Debug, Clone, Default)]
pub struct ResolvedProxy {
    pub proxy_url: Option<String>,
    pub no_proxy: Option<String>,
}

pub fn resolve_system_proxy() -> ResolvedProxy {
    // 1. Standard proxy env vars always win
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = env::var(var) {
            if !val.trim().is_empty() {
                let no_proxy = env::var("NO_PROXY").or_else(|_| env::var("no_proxy")).ok();
                return ResolvedProxy {
                    proxy_url: Some(val),
                    no_proxy,
                };
            }
        }
    }

    #[cfg(target_os = "macos")]
    if let Some(p) = resolve_macos_scutil_proxy() {
        return p;
    }

    #[cfg(target_os = "windows")]
    if let Some(p) = resolve_windows_inet_proxy() {
        return p;
    }

    ResolvedProxy::default()
}

#[cfg(target_os = "macos")]
fn resolve_macos_scutil_proxy() -> Option<ResolvedProxy> {
    let out = std::process::Command::new("scutil")
        .arg("--proxy")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut https_enable = false;
    let mut https_host = None;
    let mut https_port = None;
    let mut socks_enable = false;
    let mut socks_host = None;
    let mut socks_port = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "HTTPSEnable" => https_enable = v == "1",
                "HTTPSProxy" => https_host = Some(v.to_string()),
                "HTTPSPort" => https_port = Some(v.to_string()),
                "SOCKSEnable" => socks_enable = v == "1",
                "SOCKSProxy" => socks_host = Some(v.to_string()),
                "SOCKSPort" => socks_port = Some(v.to_string()),
                _ => {}
            }
        }
    }

    if https_enable {
        if let (Some(h), Some(p)) = (https_host, https_port) {
            return Some(ResolvedProxy {
                proxy_url: Some(format!("http://{h}:{p}")),
                no_proxy: None,
            });
        }
    }
    if socks_enable {
        if let (Some(h), Some(p)) = (socks_host, socks_port) {
            return Some(ResolvedProxy {
                proxy_url: Some(format!("socks5h://{h}:{p}")),
                no_proxy: None,
            });
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn resolve_windows_inet_proxy() -> Option<ResolvedProxy> {
    // Query HKCU Internet Settings without triggering WPAD network stalls
    let out = std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyEnable",
        ])
        .output()
        .ok()?;
    let enabled_text = String::from_utf8_lossy(&out.stdout);
    if !enabled_text.contains("0x1") {
        return None;
    }
    let server_out = std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "/v",
            "ProxyServer",
        ])
        .output()
        .ok()?;
    let server_text = String::from_utf8_lossy(&server_out.stdout);
    for line in server_text.lines() {
        if line.contains("ProxyServer") {
            if let Some(val) = line.split_whitespace().last() {
                let url = if val.contains("://") {
                    val.to_string()
                } else {
                    format!("http://{val}")
                };
                return Some(ResolvedProxy {
                    proxy_url: Some(url),
                    no_proxy: None,
                });
            }
        }
    }
    None
}

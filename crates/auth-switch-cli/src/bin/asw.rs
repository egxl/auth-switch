#[tokio::main]
async fn main() {
    let code = auth_switch_cli::cli::run_cli_from_env().await;
    std::process::exit(code);
}

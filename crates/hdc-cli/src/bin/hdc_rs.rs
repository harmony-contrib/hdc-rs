#[tokio::main]
async fn main() {
    let code = hdc_cli::run_host_cli(std::env::args()).await;
    std::process::exit(code);
}

use wire_pass_cli::commands::{run_cli, Cli};
use wire_pass_core::memory::ZeroingSystemAlloc;

#[global_allocator]
static ALLOC: ZeroingSystemAlloc = ZeroingSystemAlloc;

#[tokio::main]
async fn main() {
    let cli = <Cli as clap::Parser>::parse();
    if let Err(err) = run_cli(cli).await {
        eprintln!("wirepass error: {err}");
        std::process::exit(1);
    }
}

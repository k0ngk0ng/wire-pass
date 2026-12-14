use clap::Parser;
use std::io::Write;
use wire_pass_cli::commands::{execute, Cli, Commands};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let silent_json = matches!(cli.command, Commands::Mcp | Commands::Nmh);
    match execute(cli).await {
        Ok(val) => {
            if !silent_json {
                if let Ok(text) = serde_json::to_string_pretty(&val) {
                    let _ = writeln!(std::io::stdout(), "{text}");
                }
            }
        }
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "error: {err}");
            std::process::exit(1);
        }
    }
}

//! Distribution entry point for the saved-review application. No general command dispatcher.
use clap::{Parser, Subcommand};
use scorchkit::cli::{args::ReviewStatusArgs, read_status};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "scorchkit", version, about = "ScorchKit saved review reader")]
struct Reader {
    #[command(subcommand)]
    command: Request,
}

#[derive(Subcommand)]
enum Request {
    /// Preview or approve a saved report from standard input without opening any project files.
    ReviewStatus(ReviewStatusArgs),
    /// Identify the review instructions present at build time.
    RoleInventory,
}

fn main() -> ExitCode {
    let Request::ReviewStatus(args) = Reader::parse().command else {
        macro_rules! role {
            ($name:literal) => {
                scorchkit_core::sha256_hex(include_bytes!(concat!(
                    "../.agents/skills/scorchkit-",
                    $name,
                    "/SKILL.md"
                )))
            };
        }
        let files = serde_json::json!({
            "MANAGER": role!("manage-review"),
            "TENANT": role!("review-tenancy"),
            "SESSION": role!("review-session"),
            "AUDIT": role!("review-audit"),
            "BUILD": role!("review-build"),
            "CLOSE": role!("review-close"),
        });
        println!("{files}");
        return ExitCode::SUCCESS;
    };
    if let Err(error) = read_status(&args, None) {
        eprintln!("ScorchKit could not read this review. {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

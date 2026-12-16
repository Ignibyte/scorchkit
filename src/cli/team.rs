//! CLI adapter for the optional authenticated team service.

use std::sync::Arc;

use super::args::OutputFormat;
use crate::config::AppConfig;
use crate::engine::error::{Result, ScorchError};
use crate::team::{ReviewAction, ReviewRequest, TeamService, TeamSession};
use uuid::Uuid;

/// Start the fully preflighted loopback team backend.
///
/// # Errors
///
/// Returns before listening when any profile, secret, cell, database, object root, or policy
/// invariant fails.
pub async fn run_team_api(config: Arc<AppConfig>) -> Result<()> {
    crate::team::transport::serve(config).await
}

pub(super) async fn open_session(config: Arc<AppConfig>) -> Result<(TeamSession, (usize, usize))> {
    let unavailable =
        || ScorchError::Config("review needs a valid SCORCHKIT_TEAM_REVIEW_TOKEN binding".into());
    let bearer = zeroize::Zeroizing::new(
        std::env::var("SCORCHKIT_TEAM_REVIEW_TOKEN").map_err(|_| unavailable())?,
    );
    let service = TeamService::from_app_config(config).await?;
    let limits = (service.config().max_body_bytes, service.config().max_response_bytes);
    Ok((service.authenticate(&bearer).ok_or_else(unavailable)?, limits))
}

pub(super) async fn show(
    session: &TeamSession,
    name: String,
    revision: Option<u32>,
    format: Option<OutputFormat>,
    limit: usize,
) -> Result<()> {
    let report = session
        .review(
            Uuid::new_v4(),
            ReviewRequest { name, revision, run_id: None, action: ReviewAction::Show },
        )
        .await
        .map_err(|error| ScorchError::Config(error.message))?;
    let rendered = match format {
        None | Some(OutputFormat::Terminal) => report.text(),
        Some(OutputFormat::Json) => serde_json::to_string(&report)
            .map_err(|_| ScorchError::Config("review encoding failed".into()))?,
        Some(OutputFormat::Html) => report.html(),
        _ => return Err(ScorchError::Config("review supports terminal, JSON or HTML".into())),
    };
    if rendered.len() > limit {
        return Err(ScorchError::Config("review exceeds response budget".into()));
    }
    println!("{rendered}");
    Ok(())
}

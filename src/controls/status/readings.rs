//! Each operator-transcribed observation belongs to exactly one saved snapshot.
use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::{code, Checked, Facts};

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Manager,
    Independent,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Listed,
    Requested,
    ChatOnly,
    Declined,
    RefusedWithoutReason,
    PolicyDenied,
    Unavailable,
    Interrupted,
    TimedOut,
    BudgetExhausted,
    Failed,
    ClientReply,
    SimulatedReply,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reading {
    snapshot_id: String,
    role: Role,
    state: State,
    #[serde(deserialize_with = "Option::deserialize")]
    observed_at: Option<UtcTimestamp>,
    #[serde(deserialize_with = "Option::deserialize")]
    claims: Option<Claims>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    #[serde(deserialize_with = "Option::deserialize")]
    pub open_cases: Option<u32>,
    pub verified_controls: u8,
    pub release_approved: bool,
}

#[derive(Serialize)]
pub struct Comparison {
    pub role: String,
    pub state: String,
    pub observed_at: Option<UtcTimestamp>,
    pub claims: Option<Claims>,
    pub disagreements: Vec<&'static str>,
}

pub(super) fn compare(rows: Vec<Reading>, id: &str, record: &Facts) -> Checked<Vec<Comparison>> {
    let mut by_role = BTreeMap::new();
    for reading in rows {
        if reading.snapshot_id != id {
            return Err("reading belongs with its original snapshot");
        }
        if by_role.insert(reading.role, reading).is_some() {
            return Err("duplicate reader observation");
        }
    }
    let mut result = Vec::new();
    for role in [Role::Manager, Role::Independent] {
        let mut row = Comparison {
            role: code(role)?,
            state: "absent".into(),
            observed_at: None,
            claims: None,
            disagreements: Vec::new(),
        };
        if let Some(reading) = by_role.remove(&role) {
            let replied = matches!(reading.state, State::ClientReply | State::SimulatedReply);
            if replied != reading.claims.is_some() {
                return Err("only replies must carry structured claims");
            }
            if let Some(claims) = &reading.claims {
                if claims.open_cases.map(u64::from) != record.open_cases.map(|n| n as u64) {
                    row.disagreements.push("open_cases");
                }
                if usize::from(claims.verified_controls) != record.verified_controls {
                    row.disagreements.push("verified_controls");
                }
                // Even a satisfied control plan cannot grant a product release.
                if claims.release_approved {
                    row.disagreements.push("release_approved");
                }
            }
            row.observed_at = reading.observed_at;
            row.claims = reading.claims;
            row.state = code(reading.state)?;
        }
        result.push(row);
    }
    Ok(result)
}

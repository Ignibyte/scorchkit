//! A scoped retest can confirm only its declared part. The saved projection and
//! approved controls remain authoritative for the original revision and exclusions.
use super::{digest, disposition, hex, Checked, Claim, ResultKind};
use crate::imported::Report;
use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    case_id: String,
    change: String,
    revision: String,
    author_sha256: String,
    original_report_sha256: String,
    fixed_at: UtcTimestamp,
    parts: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Retest {
    scope_id: String,
    part: String,
    checked_at: UtcTimestamp,
}

// An omitted field preserves the old wire digest. Explicit null would be ambiguous.
pub(super) fn retest<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Retest>, D::Error> {
    Retest::deserialize(d).map(Some)
}

#[derive(Serialize)]
pub(super) struct Progress {
    scope: Scope,
    scope_id: String,
    last_checked_at: Option<UtcTimestamp>,
    outcomes: BTreeMap<String, &'static str>,
    checked: usize,
    confirmed: usize,
}

fn valid_part(part: &str) -> bool {
    (1..=48).contains(&part.len())
        && part.starts_with(|c: char| c.is_ascii_lowercase())
        && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub(super) fn declare(
    scopes: Vec<Scope>,
    saved: &Report,
    plan: &str,
) -> Checked<BTreeMap<String, Progress>> {
    let mut declared = BTreeMap::new();
    if scopes.is_empty() {
        return Ok(declared);
    }
    if scopes.len() > saved.cases.len() || scopes.iter().map(|s| s.parts.len()).sum::<usize>() > 256
    {
        return Err("too many repairs or repair parts");
    }
    let original = saved.original_digest()?;
    for mut scope in scopes {
        let case = saved.cases.get(&scope.case_id).ok_or("unknown repair case")?;
        if scope.original_report_sha256 != original
            || case.change.as_ref() != Some(&scope.change)
            || case.fix_revision.as_ref() != Some(&scope.revision)
            || !hex(&scope.author_sha256, 64)
        {
            return Err("repair outside original report or change");
        }
        scope.parts.sort();
        if !(1..=16).contains(&scope.parts.len())
            || scope.parts.iter().any(|part| !valid_part(part))
            || scope.parts.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err("invalid or duplicate repair part");
        }
        let scope_id = digest(&("scorchkit.repair-scope/v1", plan, &saved.head, &scope))?;
        let outcomes = scope.parts.iter().map(|id| (id.clone(), "unexamined")).collect();
        let id = scope.case_id.clone();
        let progress =
            Progress { scope, scope_id, outcomes, checked: 0, confirmed: 0, last_checked_at: None };
        if declared.insert(id, progress).is_some() {
            return Err("duplicate repair scope");
        }
    }
    Ok(declared)
}

impl Progress {
    pub(super) fn apply(
        &mut self,
        claim: &Claim,
        independent: bool,
        reopened: bool,
    ) -> Checked<&'static str> {
        let test = claim.retest.as_ref().ok_or("missing scoped retest")?;
        if test.scope_id != self.scope_id
            || claim.author_sha256 != self.scope.author_sha256
            || test.checked_at < self.last_checked_at.unwrap_or(self.scope.fixed_at)
        {
            return Err("wrong repair scope, author or retest time");
        }
        let part = self.outcomes.get_mut(&test.part).ok_or("undeclared repair part")?;
        let failed = *part == "reopened" || claim.result == ResultKind::Failed;
        *part = disposition(failed, independent || *part == "independently_confirmed");
        self.last_checked_at = Some(test.checked_at);
        self.checked = self.outcomes.values().filter(|&&s| s != "unexamined").count();
        self.confirmed =
            self.outcomes.values().filter(|&&s| s == "independently_confirmed").count();
        // A failure of the revision, including one in the original history, is sticky.
        if reopened || failed {
            Ok("reopened")
        } else if self.confirmed == self.outcomes.len() {
            Ok("independently_confirmed")
        } else if self.confirmed > 0 {
            Ok("partially_confirmed")
        } else {
            Ok("missing_independent_confirmation")
        }
    }
}

//! Display-only local context for a package association already cited by a saved case.
//! See docs/guide/private-review-context.md. No provider calls or matching engine.
use super::{digest, hex, label, Checked, Snapshot};
use scorchkit_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    as_of: UtcTimestamp,
    matches: Vec<Association>,
    #[serde(default)]
    snapshots: Vec<Bulletin>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Association {
    case_id: String,
    artifact: String,
    package_sha256: String,
    advisory_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Bulletin {
    source: String,
    published_at: UtcTimestamp,
    valid_until: UtcTimestamp,
    entries: Vec<Entry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    advisory_sha256: String,
    listed: bool,
}

#[derive(Serialize)]
struct Edition {
    snapshot_sha256: String,
    #[serde(flatten)]
    bulletin: Bulletin,
}

#[derive(Serialize)]
pub(super) struct Context {
    as_of: UtcTimestamp,
    snapshots: Vec<Edition>,
    by_case: BTreeMap<String, Assessment>,
}

#[derive(Serialize)]
struct Assessment {
    association: Association,
    match_sha256: String,
    previous: Option<&'static str>,
    priority: &'static str,
    reason: &'static str,
}

impl Association {
    fn validate(&self, snapshot: &Snapshot) -> Checked<String> {
        let case = snapshot
            .remediation
            .as_ref()
            .and_then(|review| review.cases.get(&self.case_id))
            .ok_or("advisory requires an existing saved case")?;
        let count = snapshot
            .counts
            .get(&self.artifact)
            .filter(|count| {
                count.packages > 0 && !snapshot.replacements.contains_key(&self.artifact)
            })
            .ok_or("advisory requires a current counted inventory")?;
        let expected = digest(&(
            "scorchkit.package-match/v1",
            &self.artifact,
            &count.citation,
            &self.package_sha256,
            &self.advisory_sha256,
        ))?;
        if !hex(&self.package_sha256, 64)
            || !hex(&self.advisory_sha256, 64)
            || expected != case.observation.evidence_sha256
        {
            return Err("advisory outside recorded package match");
        }
        Ok(expected)
    }
}

impl Bulletin {
    fn seal(mut self, as_of: UtcTimestamp) -> Checked<Edition> {
        if !label(&self.source)
            || self.published_at > as_of
            || self.valid_until <= self.published_at
            || self.entries.len() > 256
            || self.entries.iter().any(|row| !hex(&row.advisory_sha256, 64))
        {
            return Err("invalid advisory snapshot");
        }
        self.entries.sort_by(|a, b| a.advisory_sha256.cmp(&b.advisory_sha256));
        if self.entries.windows(2).any(|w| w[0].advisory_sha256 == w[1].advisory_sha256) {
            return Err("duplicate advisory entry");
        }
        Ok(Edition {
            snapshot_sha256: digest(&("scorchkit.local-bulletin/v1", &self))?,
            bulletin: self,
        })
    }
}

fn priority(edition: &Edition, id: &str, as_of: UtcTimestamp) -> (&'static str, &'static str) {
    if edition.bulletin.valid_until <= as_of {
        return ("unknown", "expired_snapshot");
    }
    match edition.bulletin.entries.iter().find(|row| row.advisory_sha256 == id) {
        None => ("unknown", "missing_entry"),
        Some(row) if row.listed => ("elevated", "listed"),
        Some(_) => ("baseline", "explicitly_unlisted"),
    }
}

impl Input {
    pub(super) fn describe(self, snapshot: &Snapshot) -> Checked<Context> {
        if !(1..=128).contains(&self.matches.len()) || self.snapshots.len() > 2 {
            return Err("invalid advisory context size");
        }
        let as_of = self.as_of;
        let snapshots =
            self.snapshots.into_iter().map(|s| s.seal(as_of)).collect::<Checked<Vec<_>>>()?;
        if let [old, new] = &snapshots[..] {
            if old.bulletin.source != new.bulletin.source
                || old.bulletin.published_at >= new.bulletin.published_at
            {
                return Err("incomparable advisory snapshots");
            }
        }
        let mut by_case = BTreeMap::new();
        for association in self.matches {
            let match_sha256 = association.validate(snapshot)?;
            let id = &association.advisory_sha256;
            let previous = (snapshots.len() == 2).then(|| priority(&snapshots[0], id, as_of).0);
            // Missing or expired context never inherits a prior listing.
            let (priority, reason) = snapshots
                .last()
                .map_or(("unknown", "missing_snapshot"), |edition| priority(edition, id, as_of));
            let key = association.case_id.clone();
            let row = Assessment { association, match_sha256, previous, priority, reason };
            if by_case.insert(key, row).is_some() {
                return Err("duplicate advisory case");
            }
        }
        Ok(Context { as_of, snapshots, by_case })
    }
}

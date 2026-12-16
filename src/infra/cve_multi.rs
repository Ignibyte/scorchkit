//! Multi-backend CVE lookup aggregator.
//!
//! [`MultiCveLookup`] wraps `Vec<Box<dyn CveLookup>>` and implements
//! [`CveLookup`] itself so it can slot into
//! [`crate::infra::cve_match::CveMatchModule`] transparently. Behavior:
//!
//! 1. **Sequential fan-out.** For each call to `query(cpe)`, run each
//!    sub-backend in order. Matches the per-fingerprint sequential
//!    pattern used by `CveMatchModule` — avoids surprising rate-limit
//!    interactions across distinct backends.
//! 2. **Per-sub-backend error isolation.** An individual `Err` is
//!    logged at `warn!` and the sub-backend contributes an empty `Vec`
//!    to the merge. The aggregate call always returns `Ok`.
//! 3. **Dedup by canonical CVE ID.** After merging, records are
//!    collapsed via `canonical_cve_key` — prefer a `CVE-YYYY-NNNN`
//!    `id`, else search [`CveRecord::aliases`] for one, else fall back
//!    to the raw `id`. On collision, the record with the **higher
//!    `cvss_score`** wins (`None < Some(0.0)`); equal scores defer to
//!    first-seen.
//!
//! ## Config
//!
//! Selected via `[cve] backend = "composite"` + `[cve.composite]
//! sources = ["nvd", "osv"]`. The factory
//! [`crate::infra::cve_lookup::build_cve_lookup`] builds each
//! sub-backend from its own `[cve.nvd]` / `[cve.osv]` block and wraps
//! the Vec in `MultiCveLookup::new`. Empty `sources` is rejected at
//! construction time — fail loudly on user-facing config mistakes.
//!
//! ## What's out of scope
//!
//! - **Concurrent fan-out.** Sub-backends already own their own rate
//!   limiters; concurrent calls would need a shared futures crate
//!   (dependency churn) for marginal latency win (~500ms per
//!   fingerprint). Revisit in a v2 aggregator pipeline if operators
//!   ask.
//! - **Cross-backend severity reconciliation beyond max-CVSS.**
//!   Picking the higher `cvss_score` is the simplest deterministic
//!   rule; rigorous reconciliation (weighting vendor advisories vs
//!   NVD analysts) is a future enhancement.

use async_trait::async_trait;
use tracing::warn;

use crate::engine::cve::{CveLookup, CveRecord};
use crate::engine::error::Result;

/// Aggregates multiple [`CveLookup`] sub-backends behind a single
/// [`CveLookup`] surface with dedup by canonical CVE ID.
pub struct MultiCveLookup {
    sources: Vec<Box<dyn CveLookup>>,
}

impl std::fmt::Debug for MultiCveLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiCveLookup")
            .field("source_count", &self.sources.len())
            .finish_non_exhaustive()
    }
}

impl MultiCveLookup {
    /// Build a new aggregator over the supplied sub-backends.
    ///
    /// An empty `sources` list yields a lookup that always returns
    /// `Ok(vec![])`; the factory
    /// [`crate::infra::cve_lookup::build_cve_lookup`] rejects empty
    /// sources at config-parse time so that case doesn't occur in
    /// practice.
    #[must_use]
    pub const fn new(sources: Vec<Box<dyn CveLookup>>) -> Self {
        Self { sources }
    }
}

#[async_trait]
impl CveLookup for MultiCveLookup {
    async fn query(&self, cpe: &str) -> Result<Vec<CveRecord>> {
        let mut merged: Vec<CveRecord> = Vec::new();
        for (idx, source) in self.sources.iter().enumerate() {
            match source.query(cpe).await {
                Ok(records) => merged.extend(records),
                Err(e) => {
                    warn!("cve_multi: source #{idx} failed for {cpe}: {e}");
                }
            }
        }
        Ok(dedupe_by_canonical_id(merged))
    }
}

/// Return the canonical dedup key for `record`:
///
/// 1. If `record.id` starts with `CVE-`, use it as-is.
/// 2. Else scan `record.aliases` for a `CVE-`-prefixed entry and use
///    the first match.
/// 3. Else fall back to `record.id` verbatim.
///
/// This means a `GHSA-...` record from OSV with `aliases =
/// ["CVE-2024-9999"]` dedupes cleanly against an NVD record
/// whose `id = "CVE-2024-9999"`.
#[must_use]
pub(crate) fn canonical_cve_key(record: &CveRecord) -> &str {
    if record.id.starts_with("CVE-") {
        return &record.id;
    }
    for alias in &record.aliases {
        if alias.starts_with("CVE-") {
            return alias.as_str();
        }
    }
    &record.id
}

/// Deduplicate `records` by canonical CVE ID, preferring higher
/// `cvss_score`. Equal scores (including both `None`) preserve
/// first-seen order — stable given stable iteration order.
///
/// Allocation is `O(N)` in the input size; stable across identical
/// inputs.
#[must_use]
pub(crate) fn dedupe_by_canonical_id(records: Vec<CveRecord>) -> Vec<CveRecord> {
    // `by_key[canonical_key] = position in `out`.
    let mut out: Vec<CveRecord> = Vec::with_capacity(records.len());
    let mut by_key: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

    for record in records {
        let key = canonical_cve_key(&record).to_string();
        if let Some(&pos) = by_key.get(&key) {
            // Existing record — keep whichever has the higher CVSS.
            let incoming_score = record.cvss_score.unwrap_or(f64::NEG_INFINITY);
            let existing_score = out[pos].cvss_score.unwrap_or(f64::NEG_INFINITY);
            if incoming_score > existing_score {
                out[pos] = record;
            }
            // On equal score we keep the first-seen record.
        } else {
            by_key.insert(key, out.len());
            out.push(record);
        }
    }
    out
}

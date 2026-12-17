//! Compatibility by declared format. A descriptor is not an observed read.

use super::{Artifact, Checked, Control, Kind, Plan};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub(super) struct Matches {
    pub(super) source: &'static str,
    inventory: &'static str,
    pub(super) records: BTreeMap<String, Match>,
}

#[derive(Serialize)]
pub(super) struct Match {
    pub(super) kind: Kind,
    name_sha256: String,
    pub(super) reader: Option<&'static str>,
    reason: &'static str,
    controls: BTreeMap<Control, &'static str>,
}

impl Kind {
    const fn reader(self) -> (Option<&'static str>, &'static str) {
        match self {
            Self::CargoLock => (Some("cargo_lock"), "inventory only"),
            Self::NpmLock => (Some("npm_lock"), "inventory only"),
            Self::Spdx => (Some("spdx"), "inventory only"),
            Self::CycloneDx => (Some("cyclone_dx"), "inventory only"),
            Self::ControlTest => (Some("control_test"), "requires recorded cases"),
            Self::BuildProvenance => {
                (Some("build_provenance"), "requires an inventory and release binding")
            }
            Self::EmptyFindings => (Some("review-findings"), "empty export gives no assurance"),
            Self::Source => (None, "source context only"),
            Self::Other => (None, "unsupported format"),
        }
    }

    pub(super) const fn inventory(self) -> bool {
        matches!(self, Self::CargoLock | Self::NpmLock | Self::Spdx | Self::CycloneDx)
    }

    const fn reason(self, id: Control) -> &'static str {
        match (self, id) {
            (Self::Other, _) => "unsupported format",
            (Self::BuildProvenance, Control::Build)
            | (Self::ControlTest, Control::Tenant | Control::Audit | Control::Session) => {
                "candidate"
            }
            (kind, Control::Build) if kind.inventory() => "needs linked provenance",
            _ => "does not establish this control",
        }
    }
}

pub(super) fn match_records(plan: &Plan, artifacts: Vec<Artifact>) -> Checked<Matches> {
    let mut source = "missing";
    let mut inventory = "missing";
    let mut records = BTreeMap::new();
    for a in artifacts {
        if a.kind == Kind::Source {
            source = "declared";
        }
        if a.kind.inventory() {
            inventory = "compatible format";
        }
        let (reader, reason) = a.kind.reader();
        let controls = plan
            .controls
            .iter()
            .map(|(&id, rule)| {
                (id, if rule.exclude.is_some() { "excluded" } else { a.kind.reason(id) })
            })
            .collect();
        let matched = Match {
            kind: a.kind,
            reader,
            reason,
            controls,
            name_sha256: scorchkit_core::sha256_hex(a.name.as_bytes()),
        };
        if records.insert(a.sha256, matched).is_some() {
            return Err("duplicate artifact digest");
        }
    }
    Ok(Matches { source, inventory, records })
}

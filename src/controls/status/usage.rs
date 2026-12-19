//! Fold private cumulative counters by reader, source, session and counter period.
//! Neither a displayed reading nor a later replay creates another usage observation.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, num::NonZeroU16};

use super::{code, Checked};

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Reader {
    Panel,
    Manager,
    Independent,
}

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Source {
    SimulationEstimate,
    ClientEstimate,
    ClientReport,
    BillingStatement,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sample {
    snapshot_id: String,
    reader: Reader,
    source: Source,
    session: NonZeroU16,
    period: NonZeroU16,
    sequence: NonZeroU16,
    counters: Counters,
}

#[derive(Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Counters {
    input: u32,
    output: u32,
    cached_input: Option<u32>,
    reasoning_output: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    charge_microusd: Option<u32>,
}

#[derive(Serialize)]
pub struct Summary {
    pub reader: String,
    pub source: String,
    pub periods: usize,
    pub reset: bool,
    pub input: Option<u64>,
    pub output: Option<u64>,
    pub cached_input: Option<u64>,
    pub reasoning_output: Option<u64>,
    pub charge_microusd: Option<u64>,
    pub input_change: Option<u64>,
    pub output_change: Option<u64>,
}

type Period = BTreeMap<NonZeroU16, Counters>;
type Sessions = BTreeMap<(NonZeroU16, NonZeroU16), Period>;

fn decreased(period: &Period, read: impl Fn(&Counters) -> Option<u32>) -> bool {
    let mut previous = 0;
    for n in period.values().filter_map(read) {
        if n < previous {
            return true;
        }
        previous = n;
    }
    false
}

fn has_reset(period: &Period) -> bool {
    decreased(period, |s| Some(s.input))
        || decreased(period, |s| Some(s.output))
        || decreased(period, |s| s.cached_input)
        || decreased(period, |s| s.reasoning_output)
        // A cumulative subset cannot grow faster than its total. Compare only
        // observations with known subsets, including across missing samples.
        || decreased(period, |s| s.cached_input.map(|n| s.input - n))
        || decreased(period, |s| s.reasoning_output.map(|n| s.output - n))
        || decreased(period, |s| s.charge_microusd)
}

fn summarize_group(reader: Reader, source: Source, sessions: &Sessions) -> Checked<Summary> {
    let reset = sessions.values().any(has_reset);
    // All summands are u32, with at most 64 nonempty periods. Missing counters
    // remain unknown. Subsets of tokens never contribute to the total twice.
    let total = |read: fn(&Counters) -> Option<u32>| -> Option<u64> {
        if reset {
            return None;
        }
        sessions.values().map(|p| read(p.last_key_value()?.1).map(u64::from)).sum()
    };
    let change = |read: fn(&Counters) -> u32| -> Option<u64> {
        if reset || sessions.values().any(|p| p.len() < 2) {
            return None;
        }
        sessions
            .values()
            .map(|p| {
                let start = read(p.first_key_value()?.1);
                let end = read(p.last_key_value()?.1);
                end.checked_sub(start).map(u64::from)
            })
            .sum()
    };
    Ok(Summary {
        reader: code(reader)?,
        source: code(source)?,
        periods: sessions.len(),
        reset,
        input: total(|s| Some(s.input)),
        output: total(|s| Some(s.output)),
        cached_input: total(|s| s.cached_input),
        reasoning_output: total(|s| s.reasoning_output),
        charge_microusd: total(|s| s.charge_microusd),
        input_change: change(|s| s.input),
        output_change: change(|s| s.output),
    })
}

pub(super) fn summarize(samples: Vec<Sample>, id: &str) -> Checked<Vec<Summary>> {
    if samples.len() > 64 {
        return Err("too many usage observations");
    }
    let mut groups: BTreeMap<(Reader, Source), Sessions> = BTreeMap::new();
    for s in samples {
        let counts = &s.counters;
        if s.snapshot_id != id
            || counts.cached_input.is_some_and(|n| n > counts.input)
            || counts.reasoning_output.is_some_and(|n| n > counts.output)
        {
            return Err("invalid usage snapshot or token subset");
        }
        let period = groups
            .entry((s.reader, s.source))
            .or_default()
            .entry((s.session, s.period))
            .or_default();
        if period.get(&s.sequence).is_some_and(|prior| prior != counts) {
            return Err("conflicting usage observation");
        }
        period.insert(s.sequence, s.counters);
    }
    groups
        .into_iter()
        .map(|((reader, source), periods)| summarize_group(reader, source, &periods))
        .collect()
}

//! In-memory fixture-backed [`CveLookup`] for tests and examples.
//!
//! `MockCveLookup` stores a `HashMap<String, Vec<CveRecord>>` keyed by
//! CPE and returns those records on query. Unknown CPEs return an empty
//! vec. Useful for exercising
//! [`crate::infra::cve_match::CveMatchModule`] end-to-end without a
//! live CVE backend.

use std::collections::HashMap;

use async_trait::async_trait;

use crate::engine::cve::{CveLookup, CveRecord};
use crate::engine::error::Result;

/// Fixture-backed [`CveLookup`] implementation.
#[derive(Debug, Default)]
pub struct MockCveLookup {
    fixtures: HashMap<String, Vec<CveRecord>>,
}

impl MockCveLookup {
    /// Create an empty mock lookup. Every query returns an empty vec.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed the mock with a CPE → record mapping. Chainable.
    #[must_use]
    pub fn with_fixture(mut self, cpe: impl Into<String>, records: Vec<CveRecord>) -> Self {
        self.fixtures.insert(cpe.into(), records);
        self
    }
}

#[async_trait]
impl CveLookup for MockCveLookup {
    async fn query(&self, cpe: &str) -> Result<Vec<CveRecord>> {
        Ok(self.fixtures.get(cpe).cloned().unwrap_or_default())
    }
}

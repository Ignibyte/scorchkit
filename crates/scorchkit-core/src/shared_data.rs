//! Shared data store for inter-module communication.
//!
//! Modules can publish discovered data (URLs, forms, technologies) during
//! their scan, and downstream modules can read it. Thread-safe via
//! `std::sync::RwLock` for concurrent module execution.

use std::collections::HashMap;
use std::sync::RwLock;

use crate::{AdapterExecutionAssessment, ApplicationPentestScenario};

/// Well-known keys for shared data.
pub mod keys {
    /// URLs discovered by the crawler module.
    pub const URLS: &str = "urls";
    /// Form endpoint URLs discovered by the crawler.
    pub const FORMS: &str = "forms";
    /// Query parameter names discovered by the crawler.
    pub const PARAMS: &str = "params";
    /// Technology identifiers detected by the tech module.
    pub const TECHNOLOGIES: &str = "technologies";
    /// Subdomains discovered by the subdomain module.
    pub const SUBDOMAINS: &str = "subdomains";
}

/// Thread-safe shared data store for inter-module communication.
///
/// Modules publish discovered data during their scan phase, and downstream
/// modules read it. The store uses `RwLock` for safe concurrent access.
#[derive(Debug, Default)]
pub struct SharedData {
    store: RwLock<HashMap<String, Vec<String>>>,
    adapter_assessments: RwLock<HashMap<String, AdapterExecutionAssessment>>,
    application_pentest_scenario: RwLock<Option<ApplicationPentestScenario>>,
}

impl SharedData {
    /// Create a new empty shared data store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            store: RwLock::new(HashMap::new()),
            adapter_assessments: RwLock::new(HashMap::new()),
            application_pentest_scenario: RwLock::new(None),
        }
    }

    /// Publish data under a key, extending any existing entries.
    ///
    /// Thread-safe: acquires a write lock.
    pub fn publish(&self, key: &str, values: Vec<String>) {
        if values.is_empty() {
            return;
        }
        if let Ok(mut store) = self.store.write() {
            store.entry(key.to_string()).or_default().extend(values);
        }
    }

    /// Read all values for a key. Returns an empty vec if the key doesn't exist.
    ///
    /// Thread-safe: acquires a read lock.
    #[must_use]
    pub fn get(&self, key: &str) -> Vec<String> {
        self.store.read().ok().and_then(|s| s.get(key).cloned()).unwrap_or_default()
    }

    /// Check if any data has been published for a key.
    #[must_use]
    pub fn has(&self, key: &str) -> bool {
        self.store.read().ok().is_some_and(|s| s.get(key).is_some_and(|v| !v.is_empty()))
    }

    /// Publish the latest typed assessment for one adapter.
    pub fn publish_adapter_assessment(&self, assessment: AdapterExecutionAssessment) {
        if let Ok(mut assessments) = self.adapter_assessments.write() {
            assessments.insert(assessment.adapter_id.clone(), assessment);
        }
    }

    /// Return one adapter assessment without removing it.
    #[must_use]
    pub fn adapter_assessment(&self, adapter_id: &str) -> Option<AdapterExecutionAssessment> {
        self.adapter_assessments
            .read()
            .ok()
            .and_then(|assessments| assessments.get(adapter_id).cloned())
    }

    /// Return every published assessment in stable adapter order.
    #[must_use]
    pub fn adapter_assessments(&self) -> Vec<AdapterExecutionAssessment> {
        let Some(assessments) = self.adapter_assessments.read().ok() else {
            return Vec::new();
        };
        let mut values: Vec<_> = assessments.values().cloned().collect();
        values.sort_by(|left, right| left.adapter_id.cmp(&right.adapter_id));
        values
    }

    /// Bind one exact application-pentest scenario to its selected trusted module.
    pub fn publish_application_pentest_scenario(&self, scenario: ApplicationPentestScenario) {
        if let Ok(mut selected) = self.application_pentest_scenario.write() {
            *selected = Some(scenario);
        }
    }

    /// Return the exact application-pentest scenario selected for this isolated module context.
    #[must_use]
    pub fn application_pentest_scenario(&self) -> Option<ApplicationPentestScenario> {
        self.application_pentest_scenario.read().ok().and_then(|selected| selected.clone())
    }
}

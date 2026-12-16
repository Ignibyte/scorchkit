//! One provider-neutral application service for control commands and queries.

#[cfg(feature = "storage")]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
#[cfg(feature = "storage")]
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(feature = "storage")]
use futures_util::TryStreamExt;
use scorchkit_time::UtcTimestamp;
#[cfg(feature = "storage")]
use sqlx::PgPool;
#[cfg(feature = "storage")]
use url::Url;
use uuid::Uuid;

use super::journal::{ControlEventJournal, JournaledJobStore};
use crate::config::AppConfig;
use crate::engine::error::ScorchError;
use crate::engine::observation::{redact_text, redact_url};
use crate::engine::policy::{Capability, EffectClass, Engagement, PolicyTarget};
use crate::runner::job::{DastJobRequest, InMemoryJobStore, JobStore, ScanJob, ScanJobService};
#[cfg(feature = "storage")]
use crate::storage::jobs::PostgresJobStore;
use crate::webhooks::WebhookService;
use scorchkit_control::{
    description_v1, resolve_configuration, ConfigurationResolutionRequestV1, ControlCommandV1,
    ControlErrorCodeV1, ControlErrorV1, ControlEventBatchV1, ControlOperationV1,
    ControlPrincipalKindV1, ControlPrincipalV1, ControlQueryV1, ControlRequestV1,
    ControlResponseOutcomeV1, ControlResponseV1, ControlResultV1, ControlTargetKindV1,
    EventCursorV1, JobProgressViewV1, JobViewV1, ModelReadinessViewV1, ModuleViewV1, PageRequestV1,
    PageV1, ResolvedConfigurationV1, CONTROL_API_SCHEMA_V1,
};

const MAX_CONTROL_RECOVERY_CANDIDATES: usize = 1_000;
#[cfg(feature = "storage")]
use scorchkit_control::{
    EvidenceViewV1, FindingCorrelationFacetV1, FindingTriageSubjectViewV1, FindingTriageViewV1,
    FindingViewV1, ProjectReportViewV1, ProjectViewV1, TargetViewV1,
};

#[derive(Clone)]
struct VerifiedControlPrincipal {
    projection: ControlPrincipalV1,
}

#[cfg(feature = "storage")]
struct TransitionFindingInput {
    finding_id: Uuid,
    state: String,
    reason: String,
    evidence_ids: Vec<String>,
    model_analysis_identity: Option<String>,
}

#[cfg(feature = "storage")]
fn control_now() -> Result<scorchkit_control::ControlTimestampV1, ControlErrorV1> {
    time::OffsetDateTime::now_utc().try_into().map_err(|error| {
        ControlErrorV1::new(ControlErrorCodeV1::CanonicalProjectionMismatch, error)
    })
}

#[cfg(feature = "storage")]
struct FindingSuppressionInput {
    finding_id: Uuid,
    scope: String,
    reason: String,
    expires_at: Option<scorchkit_control::ControlTimestampV1>,
    review_at: Option<scorchkit_control::ControlTimestampV1>,
}

#[cfg(feature = "storage")]
struct FindingCorrelationInput {
    finding_id: Uuid,
    contributing_finding_ids: Vec<Uuid>,
    evidence_ids: Vec<String>,
    facets: Vec<FindingCorrelationFacetV1>,
    explanation: String,
}

impl VerifiedControlPrincipal {
    fn local(config: &AppConfig) -> Self {
        Self {
            projection: ControlPrincipalV1 {
                kind: ControlPrincipalKindV1::LocalProcess,
                subject: "local-scorchkit-process".to_string(),
                engagement_id: config.engagement.as_ref().map(|engagement| engagement.id),
            },
        }
    }

    #[cfg(any(feature = "control-api", feature = "mcp"))]
    const fn authenticated(subject: String, engagement_id: Uuid) -> Self {
        Self {
            projection: ControlPrincipalV1 {
                kind: ControlPrincipalKindV1::AuthenticatedBearer,
                subject,
                engagement_id: Some(engagement_id),
            },
        }
    }
}

/// The single composed application-service boundary used by all control adapters.
#[derive(Clone)]
pub struct ControlService {
    config: Arc<AppConfig>,
    jobs: ScanJobService,
    journal: Arc<ControlEventJournal>,
    #[cfg(feature = "storage")]
    pool: Option<PgPool>,
}

impl std::fmt::Debug for ControlService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ControlService")
            .field("database_available", &self.database_available())
            .finish_non_exhaustive()
    }
}

impl ControlService {
    /// Build a process-local service with no durable project storage.
    #[must_use]
    pub fn in_memory(config: Arc<AppConfig>) -> Self {
        let store: Arc<dyn JobStore> = Arc::new(InMemoryJobStore::new());
        Self::from_parts(config, store, None, None)
    }

    /// Build a persistent service over one already-migrated pool.
    #[cfg(feature = "storage")]
    #[must_use]
    pub fn persistent(
        config: Arc<AppConfig>,
        pool: PgPool,
        webhooks: Option<Arc<WebhookService>>,
    ) -> Self {
        let store: Arc<dyn JobStore> = Arc::new(PostgresJobStore::new(pool.clone()));
        Self::from_parts(config, store, Some(pool), webhooks)
    }

    fn from_parts(
        config: Arc<AppConfig>,
        store: Arc<dyn JobStore>,
        #[cfg(feature = "storage")] pool: Option<PgPool>,
        #[cfg(not(feature = "storage"))] _pool: Option<()>,
        webhooks: Option<Arc<WebhookService>>,
    ) -> Self {
        let journal = Arc::new(ControlEventJournal::new(
            config.control_api.max_journal_events,
            config.control_api.max_event_bytes,
        ));
        let store: Arc<dyn JobStore> =
            Arc::new(JournaledJobStore::new(store, Arc::clone(&journal)));
        let mut jobs = ScanJobService::new(Arc::clone(&config), store);
        if let Some(webhooks) = webhooks {
            jobs = jobs.with_webhooks(webhooks);
        }
        Self {
            config,
            jobs,
            journal,
            #[cfg(feature = "storage")]
            pool,
        }
    }

    /// Execute as the current local process.
    pub async fn execute_local(&self, request: ControlRequestV1) -> ControlResponseV1 {
        self.execute(VerifiedControlPrincipal::local(&self.config), request).await
    }

    /// Execute for an identity established by an authenticated transport adapter.
    #[cfg(any(feature = "control-api", feature = "mcp"))]
    pub(crate) async fn execute_authenticated(
        &self,
        subject: String,
        engagement_id: Uuid,
        request: ControlRequestV1,
    ) -> ControlResponseV1 {
        self.execute(VerifiedControlPrincipal::authenticated(subject, engagement_id), request).await
    }

    /// Borrow the ordered event journal for an authenticated streaming adapter.
    #[must_use]
    pub const fn journal(&self) -> &Arc<ControlEventJournal> {
        &self.journal
    }

    /// Whether durable project storage is configured.
    #[must_use]
    pub const fn database_available(&self) -> bool {
        #[cfg(feature = "storage")]
        {
            self.pool.is_some()
        }
        #[cfg(not(feature = "storage"))]
        {
            false
        }
    }

    /// Borrow the shared lifecycle adapter for background workers owned by another host adapter.
    #[cfg(feature = "storage")]
    #[must_use]
    pub(crate) const fn job_service(&self) -> &ScanJobService {
        &self.jobs
    }

    /// Exact engagement identity composed into this service.
    #[cfg(feature = "control-api")]
    #[must_use]
    pub(crate) fn configured_engagement_id(&self) -> Option<Uuid> {
        self.config.engagement.as_ref().map(|engagement| engagement.id)
    }

    async fn execute(
        &self,
        principal: VerifiedControlPrincipal,
        request: ControlRequestV1,
    ) -> ControlResponseV1 {
        let request_id = request.request_id;
        let result = self.dispatch(&principal, request).await;
        let response = ControlResponseV1 {
            schema_version: CONTROL_API_SCHEMA_V1.to_string(),
            request_id,
            principal: principal.projection,
            result: match result {
                Ok(result) => ControlResponseOutcomeV1::Success(Box::new(result)),
                Err(error) => ControlResponseOutcomeV1::Error(error),
            },
        };
        self.enforce_response_bound(response)
    }

    async fn dispatch(
        &self,
        principal: &VerifiedControlPrincipal,
        request: ControlRequestV1,
    ) -> Result<ControlResultV1, ControlErrorV1> {
        request.validate()?;
        self.verify_principal_binding(principal, request.engagement_id)?;
        match request.operation {
            ControlOperationV1::Query(query) => self.query(principal, *query).await,
            ControlOperationV1::Command(command) => self.command(principal, command).await,
        }
    }

    async fn query(
        &self,
        principal: &VerifiedControlPrincipal,
        query: ControlQueryV1,
    ) -> Result<ControlResultV1, ControlErrorV1> {
        match query {
            ControlQueryV1::Describe => description_v1().map(ControlResultV1::Description),
            ControlQueryV1::ResolveConfiguration(request) => {
                self.resolve_configuration(principal, *request).map(ControlResultV1::Configuration)
            }
            ControlQueryV1::GetEngagement => {
                let engagement = self.require_engagement()?;
                engagement_view(engagement).map(ControlResultV1::Engagement)
            }
            ControlQueryV1::GetModelReadiness => Ok(ControlResultV1::ModelReadiness(
                crate::model_analysis::model_readiness(&self.config.model_analysis)
                    .into_iter()
                    .map(model_readiness_view)
                    .collect(),
            )),
            ControlQueryV1::ListJobs { page } => {
                self.list_jobs(page).await.map(ControlResultV1::Jobs)
            }
            ControlQueryV1::GetJob { id } => self
                .jobs
                .get(id)
                .await
                .map_err(control_error)
                .and_then(|job| job_view(&job))
                .map(ControlResultV1::Job),
            ControlQueryV1::ListModules { family, page } => {
                let modules = module_views(&self.config)?;
                paginate_modules(
                    modules,
                    family.as_deref(),
                    &page,
                    self.config.control_api.default_page_size,
                )
                .map(ControlResultV1::Modules)
            }
            ControlQueryV1::ReadEvents { cursor } => {
                self.read_events(cursor).map(ControlResultV1::Events)
            }
            #[cfg(feature = "storage")]
            ControlQueryV1::ListProjects { page } => {
                self.list_projects(page).await.map(ControlResultV1::Projects)
            }
            #[cfg(feature = "storage")]
            ControlQueryV1::GetProject { id } => {
                self.get_project(id).await.map(ControlResultV1::Project)
            }
            #[cfg(feature = "storage")]
            ControlQueryV1::ListTargets { project_id, page } => {
                self.list_targets(project_id, page).await.map(ControlResultV1::Targets)
            }
            #[cfg(feature = "storage")]
            ControlQueryV1::ListFindings { project_id, page } => {
                self.list_findings(project_id, page).await.map(ControlResultV1::Findings)
            }
            #[cfg(feature = "storage")]
            ControlQueryV1::GetFinding { id } => {
                self.get_finding(id).await.map(ControlResultV1::Finding)
            }
            #[cfg(feature = "storage")]
            ControlQueryV1::ListEvidence { finding_id, page } => {
                self.list_evidence(finding_id, page).await.map(ControlResultV1::Evidence)
            }
            #[cfg(feature = "storage")]
            ControlQueryV1::GetProjectReport { project_id } => {
                self.project_report(project_id).await.map(ControlResultV1::Report)
            }
            #[cfg(not(feature = "storage"))]
            ControlQueryV1::ListProjects { .. }
            | ControlQueryV1::GetProject { .. }
            | ControlQueryV1::ListTargets { .. }
            | ControlQueryV1::ListFindings { .. }
            | ControlQueryV1::GetFinding { .. }
            | ControlQueryV1::ListEvidence { .. }
            | ControlQueryV1::GetProjectReport { .. } => Err(storage_unavailable()),
        }
    }

    async fn command(
        &self,
        principal: &VerifiedControlPrincipal,
        command: ControlCommandV1,
    ) -> Result<ControlResultV1, ControlErrorV1> {
        let engagement = self.require_bound_engagement(principal)?;
        #[cfg(feature = "storage")]
        let command = match command {
            command @ (ControlCommandV1::TransitionFinding { .. }
            | ControlCommandV1::CreateFindingSuppression { .. }
            | ControlCommandV1::RecordFindingCorrelation { .. }) => {
                return self.finding_triage_command(principal, engagement, command).await;
            }
            command => command,
        };
        match command {
            ControlCommandV1::StartJob { target, profile, modules, skip } => {
                let target = canonical_new_control_web_target(&target)?;
                let request = DastJobRequest::new(target, profile, engagement.clone())
                    .with_modules(modules)
                    .with_skip(skip);
                let job = self.jobs.submit(request).await.map_err(control_error)?;
                let id = job.id;
                let jobs = self.jobs.clone();
                tokio::spawn(async move {
                    if let Err(error) = jobs.run(id).await {
                        tracing::warn!(
                            event = "control.job.background_failed",
                            job_id = %id,
                            error = %redact_text(&error.to_string()),
                            "control job execution failed"
                        );
                    }
                });
                job_view(&job).map(ControlResultV1::Job)
            }
            ControlCommandV1::CancelJob { id } => {
                let current = self.jobs.get(id).await.map_err(control_error)?;
                authorize_job_cancellation(engagement, &current)?;
                self.jobs
                    .cancel(id)
                    .await
                    .map_err(control_error)
                    .and_then(|job| job_view(&job))
                    .map(ControlResultV1::Job)
            }
            ControlCommandV1::ResumeJob { id } => {
                let current = self.jobs.get(id).await.map_err(control_error)?;
                validate_resumable_job_target(&current)?;
                authorize_job_target(
                    engagement,
                    &current,
                    profile_effect(&current.request.profile)?,
                )?;
                self.jobs
                    .resume(id)
                    .await
                    .map_err(control_error)
                    .and_then(|job| job_view(&job))
                    .map(ControlResultV1::Job)
            }
            ControlCommandV1::RecoverJobs => self.recover_jobs(engagement).await,
            #[cfg(feature = "storage")]
            ControlCommandV1::TransitionFinding { .. }
            | ControlCommandV1::CreateFindingSuppression { .. }
            | ControlCommandV1::RecordFindingCorrelation { .. } => unreachable!(),
            #[cfg(feature = "storage")]
            ControlCommandV1::CreateProject { name, description } => self
                .create_project(engagement, &name, &description)
                .await
                .map(ControlResultV1::Project),
            #[cfg(feature = "storage")]
            ControlCommandV1::DeleteProject { id } => {
                self.delete_project(engagement, id).await.map(|changed| {
                    ControlResultV1::Acknowledged { changed, affected: u32::from(changed) }
                })
            }
            #[cfg(feature = "storage")]
            ControlCommandV1::AddTarget { project_id, url, label } => self
                .add_target(engagement, project_id, &url, &label)
                .await
                .map(ControlResultV1::Target),
            #[cfg(feature = "storage")]
            ControlCommandV1::RemoveTarget { project_id, target_id } => {
                self.remove_target(engagement, project_id, target_id).await.map(|changed| {
                    ControlResultV1::Acknowledged { changed, affected: u32::from(changed) }
                })
            }
            #[cfg(not(feature = "storage"))]
            ControlCommandV1::CreateProject { .. }
            | ControlCommandV1::DeleteProject { .. }
            | ControlCommandV1::AddTarget { .. }
            | ControlCommandV1::RemoveTarget { .. }
            | ControlCommandV1::TransitionFinding { .. }
            | ControlCommandV1::CreateFindingSuppression { .. }
            | ControlCommandV1::RecordFindingCorrelation { .. } => Err(storage_unavailable()),
        }
    }

    #[cfg(feature = "storage")]
    async fn finding_triage_command(
        &self,
        principal: &VerifiedControlPrincipal,
        engagement: &Engagement,
        command: ControlCommandV1,
    ) -> Result<ControlResultV1, ControlErrorV1> {
        let finding = match command {
            ControlCommandV1::TransitionFinding {
                finding_id,
                state,
                reason,
                evidence_ids,
                model_analysis_identity,
            } => {
                self.transition_finding(
                    principal,
                    engagement,
                    TransitionFindingInput {
                        finding_id,
                        state,
                        reason,
                        evidence_ids,
                        model_analysis_identity,
                    },
                )
                .await?
            }
            ControlCommandV1::CreateFindingSuppression {
                finding_id,
                scope,
                reason,
                expires_at,
                review_at,
            } => {
                self.create_finding_suppression(
                    principal,
                    engagement,
                    FindingSuppressionInput { finding_id, scope, reason, expires_at, review_at },
                )
                .await?
            }
            ControlCommandV1::RecordFindingCorrelation {
                finding_id,
                contributing_finding_ids,
                evidence_ids,
                facets,
                explanation,
            } => {
                self.record_finding_correlation(
                    principal,
                    engagement,
                    FindingCorrelationInput {
                        finding_id,
                        contributing_finding_ids,
                        evidence_ids,
                        facets,
                        explanation,
                    },
                )
                .await?
            }
            _ => unreachable!(),
        };
        Ok(ControlResultV1::Finding(finding))
    }

    fn verify_principal_binding(
        &self,
        principal: &VerifiedControlPrincipal,
        requested_engagement: Option<Uuid>,
    ) -> Result<(), ControlErrorV1> {
        if let Some(requested) = requested_engagement {
            if principal.projection.engagement_id != Some(requested) {
                return Err(ControlErrorV1::new(
                    ControlErrorCodeV1::PrincipalBindingMismatch,
                    "control principal is not bound to the requested engagement",
                ));
            }
            let current = self.require_engagement()?;
            if current.id != requested {
                return Err(ControlErrorV1::new(
                    ControlErrorCodeV1::EngagementUnavailable,
                    "requested control engagement is not the active engagement",
                ));
            }
        }
        Ok(())
    }

    fn require_engagement(&self) -> Result<&Engagement, ControlErrorV1> {
        let engagement = self.config.engagement.as_ref().ok_or_else(|| {
            ControlErrorV1::new(
                ControlErrorCodeV1::EngagementUnavailable,
                "control operation requires an active engagement",
            )
        })?;
        if !engagement.enabled {
            return Err(ControlErrorV1::new(
                ControlErrorCodeV1::EngagementUnavailable,
                "control engagement is disabled",
            ));
        }
        if engagement.is_expired() {
            return Err(ControlErrorV1::new(
                ControlErrorCodeV1::EngagementUnavailable,
                "control engagement is expired",
            ));
        }
        Ok(engagement)
    }

    fn require_bound_engagement(
        &self,
        principal: &VerifiedControlPrincipal,
    ) -> Result<&Engagement, ControlErrorV1> {
        let engagement = self.require_engagement()?;
        if principal.projection.engagement_id != Some(engagement.id) {
            return Err(ControlErrorV1::new(
                ControlErrorCodeV1::PrincipalBindingMismatch,
                "control principal is not bound to the active engagement",
            ));
        }
        Ok(engagement)
    }

    fn resolve_configuration(
        &self,
        principal: &VerifiedControlPrincipal,
        mut request: ConfigurationResolutionRequestV1,
    ) -> Result<ResolvedConfigurationV1, ControlErrorV1> {
        let engagement = self.require_bound_engagement(principal)?;
        validate_resolution_ceiling(&self.config, engagement, &mut request)?;
        resolve_configuration(
            request.ceiling,
            request.organization.as_ref(),
            request.project.as_ref(),
            request.run.as_ref(),
        )
    }

    fn read_events(&self, cursor: EventCursorV1) -> Result<ControlEventBatchV1, ControlErrorV1> {
        self.journal.replay(cursor)
    }

    async fn recover_jobs(
        &self,
        engagement: &Engagement,
    ) -> Result<ControlResultV1, ControlErrorV1> {
        authorize_control_state(engagement)?;
        let candidates = self
            .jobs
            .store()
            .list_recoverable_bounded(
                UtcTimestamp::now(),
                MAX_CONTROL_RECOVERY_CANDIDATES.saturating_add(1),
            )
            .await
            .map_err(control_error)?;
        if candidates.len() > MAX_CONTROL_RECOVERY_CANDIDATES {
            return Err(ControlErrorV1::new(
                ControlErrorCodeV1::LimitExceeded,
                "recoverable job set exceeds the bounded 1000-job command limit",
            ));
        }
        for candidate in &candidates {
            authorize_job_cancellation(engagement, candidate)?;
        }
        let ids: Vec<_> = candidates.into_iter().map(|candidate| candidate.id).collect();
        let recovered = self.jobs.recover_interrupted_ids(&ids).await.map_err(control_error)?;
        Ok(ControlResultV1::Acknowledged {
            changed: !recovered.is_empty(),
            affected: u32::try_from(recovered.len()).map_err(|_| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::LimitExceeded,
                    "recovered job count exceeds the v1 result range",
                )
            })?,
        })
    }

    async fn list_jobs(&self, page: PageRequestV1) -> Result<PageV1<JobViewV1>, ControlErrorV1> {
        validate_page(&page, self.config.control_api.default_page_size)?;
        let cursor = page.cursor.as_deref().map(decode_uuid_cursor).transpose()?;
        let requested = usize::from(page.limit);
        let jobs = self
            .jobs
            .list_page(cursor, requested.saturating_add(1))
            .await
            .map_err(control_error)?;
        let has_more = jobs.len() > requested;
        let items = jobs
            .into_iter()
            .take(requested)
            .map(|job| job_view(&job))
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor =
            has_more.then(|| items.last().map(|item| encode_uuid_cursor(item.id))).flatten();
        Ok(PageV1 { items, next_cursor })
    }

    fn enforce_response_bound(&self, mut response: ControlResponseV1) -> ControlResponseV1 {
        let oversized = serde_json::to_vec(&response).map_or(true, |serialized| {
            serialized.len() > self.config.control_api.max_response_bytes
        });
        if oversized {
            response.result = ControlResponseOutcomeV1::Error(ControlErrorV1::new(
                ControlErrorCodeV1::LimitExceeded,
                "control response exceeds the configured response limit",
            ));
        }
        response
    }

    #[cfg(feature = "storage")]
    async fn list_projects(
        &self,
        page: PageRequestV1,
    ) -> Result<PageV1<ProjectViewV1>, ControlErrorV1> {
        validate_page(&page, self.config.control_api.default_page_size)?;
        let cursor = page.cursor.as_deref().map(decode_uuid_cursor).transpose()?;
        let requested = usize::from(page.limit);
        let rows = crate::storage::projects::list_projects_page(
            self.require_pool()?,
            cursor,
            requested.saturating_add(1),
        )
        .await
        .map_err(control_error)?;
        let has_more = rows.len() > requested;
        let items: Vec<_> = rows.into_iter().take(requested).map(project_view).collect();
        let next_cursor =
            has_more.then(|| items.last().map(|item| encode_uuid_cursor(item.id))).flatten();
        Ok(PageV1 { items, next_cursor })
    }

    #[cfg(feature = "storage")]
    async fn get_project(&self, id: Uuid) -> Result<ProjectViewV1, ControlErrorV1> {
        crate::storage::projects::get_project(self.require_pool()?, id)
            .await
            .map_err(control_error)?
            .map(project_view)
            .ok_or_else(|| not_found("project"))
    }

    #[cfg(feature = "storage")]
    async fn list_targets(
        &self,
        project_id: Uuid,
        page: PageRequestV1,
    ) -> Result<PageV1<TargetViewV1>, ControlErrorV1> {
        self.get_project(project_id).await?;
        validate_page(&page, self.config.control_api.default_page_size)?;
        let cursor = page.cursor.as_deref().map(decode_uuid_cursor).transpose()?;
        let requested = usize::from(page.limit);
        let rows = crate::storage::projects::list_targets_page(
            self.require_pool()?,
            project_id,
            cursor,
            requested.saturating_add(1),
        )
        .await
        .map_err(control_error)?;
        let has_more = rows.len() > requested;
        let items =
            rows.into_iter().take(requested).map(target_view).collect::<Result<Vec<_>, _>>()?;
        let next_cursor =
            has_more.then(|| items.last().map(|item| encode_uuid_cursor(item.id))).flatten();
        Ok(PageV1 { items, next_cursor })
    }

    #[cfg(feature = "storage")]
    async fn list_findings(
        &self,
        project_id: Uuid,
        page: PageRequestV1,
    ) -> Result<PageV1<FindingViewV1>, ControlErrorV1> {
        self.get_project(project_id).await?;
        validate_page(&page, self.config.control_api.default_page_size)?;
        let cursor = page.cursor.as_deref().map(decode_uuid_cursor).transpose()?;
        let requested = usize::from(page.limit);
        let rows = crate::storage::findings::list_validated_findings_page(
            self.require_pool()?,
            project_id,
            cursor,
            requested.saturating_add(1),
        )
        .await
        .map_err(control_error)?;
        let has_more = rows.len() > requested;
        let mut items = Vec::with_capacity(requested.min(rows.len()));
        for row in rows.into_iter().take(requested) {
            items.push(finding_view(row)?);
        }
        let next_cursor =
            has_more.then(|| items.last().map(|item| encode_uuid_cursor(item.id))).flatten();
        Ok(PageV1 { items, next_cursor })
    }

    #[cfg(feature = "storage")]
    async fn get_finding(&self, id: Uuid) -> Result<FindingViewV1, ControlErrorV1> {
        crate::storage::findings::get_validated_finding(self.require_pool()?, id)
            .await
            .map_err(control_error)?
            .map(finding_view)
            .transpose()?
            .ok_or_else(|| not_found("finding"))
    }

    #[cfg(feature = "storage")]
    async fn list_evidence(
        &self,
        finding_id: Uuid,
        page: PageRequestV1,
    ) -> Result<PageV1<EvidenceViewV1>, ControlErrorV1> {
        validate_page(&page, self.config.control_api.default_page_size)?;
        let cursor = page.cursor.as_deref().map(decode_uuid_cursor).transpose()?;
        let requested = usize::from(page.limit);
        let rows = crate::storage::findings::list_validated_evidence_page(
            self.require_pool()?,
            finding_id,
            cursor,
            requested.saturating_add(1),
        )
        .await
        .map_err(control_error)?;
        let has_more = rows.len() > requested;
        let items: Vec<_> = rows.into_iter().take(requested).map(evidence_view).collect();
        let next_cursor =
            has_more.then(|| items.last().map(|item| encode_uuid_cursor(item.id))).flatten();
        Ok(PageV1 { items, next_cursor })
    }

    #[cfg(feature = "storage")]
    async fn project_report(
        &self,
        project_id: Uuid,
    ) -> Result<ProjectReportViewV1, ControlErrorV1> {
        let project = self.get_project(project_id).await?;
        let pool = self.require_pool()?;
        let target_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM project_targets WHERE project_id = $1")
                .bind(project_id)
                .fetch_one(pool)
                .await
                .map_err(|error| {
                    control_error(ScorchError::Database(format!("count report targets: {error}")))
                })?;
        let scan_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM scan_records WHERE project_id = $1")
                .bind(project_id)
                .fetch_one(pool)
                .await
                .map_err(|error| {
                    control_error(ScorchError::Database(format!("count report scans: {error}")))
                })?;
        let findings =
            crate::storage::findings::list_validated_findings_bounded(pool, project_id, 10_000)
                .await
                .map_err(control_error)?;
        let mut severity_counts = BTreeMap::new();
        let mut triage_state_counts = BTreeMap::new();
        let mut active_suppressed_count = 0_u32;
        let generated_at = control_now()?;
        for finding in &findings {
            let severity =
                finding.canonical.get("severity").and_then(serde_json::Value::as_str).ok_or_else(
                    || {
                        ControlErrorV1::new(
                            ControlErrorCodeV1::CanonicalProjectionMismatch,
                            "validated finding has no canonical severity",
                        )
                    },
                )?;
            *severity_counts.entry(severity.to_string()).or_insert(0_u32) += 1;
            let triage = finding.triage.as_ref().ok_or_else(|| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::CanonicalProjectionMismatch,
                    "validated report finding has no triage projection",
                )
            })?;
            let subject = finding.triage_subject.as_ref().ok_or_else(|| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::CanonicalProjectionMismatch,
                    "validated report finding has no triage subject",
                )
            })?;
            *triage_state_counts
                .entry(triage.history.current_state.as_str().to_string())
                .or_insert(0_u32) += 1;
            if !triage.active_suppression_ids(subject, generated_at).is_empty() {
                active_suppressed_count =
                    active_suppressed_count.checked_add(1).ok_or_else(|| {
                        ControlErrorV1::new(
                            ControlErrorCodeV1::LimitExceeded,
                            "active suppressed finding count exceeds v1",
                        )
                    })?;
            }
        }
        Ok(ProjectReportViewV1 {
            schema_version: "scorchkit.control.project-report/v1".to_string(),
            project,
            target_count: nonnegative_count(target_count, "target")?,
            scan_count: nonnegative_count(scan_count, "scan")?,
            finding_count: u32::try_from(findings.len()).map_err(|_| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::LimitExceeded,
                    "project finding count exceeds v1",
                )
            })?,
            severity_counts,
            triage_state_counts,
            active_suppressed_count,
            generated_at,
        })
    }

    #[cfg(feature = "storage")]
    async fn create_project(
        &self,
        engagement: &Engagement,
        name: &str,
        description: &str,
    ) -> Result<ProjectViewV1, ControlErrorV1> {
        authorize_control_state(engagement)?;
        crate::storage::projects::create_project(self.require_pool()?, name, description)
            .await
            .map_err(control_error)
            .map(project_view)
    }

    #[cfg(feature = "storage")]
    async fn delete_project(
        &self,
        engagement: &Engagement,
        id: Uuid,
    ) -> Result<bool, ControlErrorV1> {
        authorize_control_state(engagement)?;
        let mut transaction = self.require_pool()?.begin().await.map_err(|error| {
            control_error(ScorchError::Database(format!("begin project deletion: {error}")))
        })?;
        let locked =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM projects WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(|error| {
                    control_error(ScorchError::Database(format!(
                        "lock project for deletion: {error}"
                    )))
                })?;
        if locked.is_none() {
            return Err(not_found("project"));
        }
        let mut targets = sqlx::query_scalar::<_, String>(
            "SELECT url FROM project_targets WHERE project_id = $1 ORDER BY id",
        )
        .bind(id)
        .fetch(&mut *transaction);
        while let Some(target) = targets.try_next().await.map_err(|error| {
            control_error(ScorchError::Database(format!("read project deletion targets: {error}")))
        })? {
            authorize_control_target(engagement, &target)?;
        }
        drop(targets);
        let deleted = sqlx::query("DELETE FROM projects WHERE id = $1")
            .bind(id)
            .execute(&mut *transaction)
            .await
            .map_err(|error| {
                control_error(ScorchError::Database(format!("delete project: {error}")))
            })?
            .rows_affected()
            > 0;
        transaction.commit().await.map_err(|error| {
            control_error(ScorchError::Database(format!("commit project deletion: {error}")))
        })?;
        Ok(deleted)
    }

    #[cfg(feature = "storage")]
    async fn add_target(
        &self,
        engagement: &Engagement,
        project_id: Uuid,
        url: &str,
        label: &str,
    ) -> Result<TargetViewV1, ControlErrorV1> {
        authorize_control_state(engagement)?;
        let canonical_url = canonical_new_control_web_target(url)?;
        authorize_control_target(engagement, &canonical_url)?;
        self.get_project(project_id).await?;
        crate::storage::projects::add_target(
            self.require_pool()?,
            project_id,
            &canonical_url,
            label,
        )
        .await
        .map_err(control_error)
        .and_then(target_view)
    }

    #[cfg(feature = "storage")]
    async fn remove_target(
        &self,
        engagement: &Engagement,
        project_id: Uuid,
        target_id: Uuid,
    ) -> Result<bool, ControlErrorV1> {
        authorize_control_state(engagement)?;
        let pool = self.require_pool()?;
        let target = crate::storage::projects::get_target(pool, project_id, target_id)
            .await
            .map_err(control_error)?
            .ok_or_else(|| not_found("target"))?;
        authorize_control_target(engagement, &target.url)?;
        crate::storage::projects::remove_target(pool, project_id, target_id)
            .await
            .map_err(control_error)
    }

    #[cfg(feature = "storage")]
    async fn transition_finding(
        &self,
        principal: &VerifiedControlPrincipal,
        engagement: &Engagement,
        input: TransitionFindingInput,
    ) -> Result<FindingViewV1, ControlErrorV1> {
        self.authorize_finding_mutation(engagement, input.finding_id).await?;
        let next = input.state.parse::<scorchkit_core::FindingTriageState>().map_err(|_| {
            ControlErrorV1::new(
                ControlErrorCodeV1::InvalidRequest,
                "finding triage state is not in the closed v1 vocabulary",
            )
        })?;
        crate::storage::triage::transition_finding(
            self.require_pool()?,
            crate::storage::triage::FindingTransitionWrite {
                finding_id: input.finding_id,
                next,
                actor: triage_actor(principal),
                reason: input.reason,
                evidence_ids: input.evidence_ids,
                model_analysis_identity: input.model_analysis_identity,
                observed_at: control_now()?,
            },
        )
        .await
        .map_err(control_error)?;
        self.get_finding(input.finding_id).await
    }

    #[cfg(feature = "storage")]
    async fn create_finding_suppression(
        &self,
        principal: &VerifiedControlPrincipal,
        engagement: &Engagement,
        input: FindingSuppressionInput,
    ) -> Result<FindingViewV1, ControlErrorV1> {
        let finding = self.authorize_finding_mutation(engagement, input.finding_id).await?;
        let kind =
            input.scope.parse::<scorchkit_core::FindingSuppressionScopeKind>().map_err(|_| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::InvalidRequest,
                    "finding suppression scope is not in the closed v1 vocabulary",
                )
            })?;
        let subject = finding.triage_subject.as_ref().ok_or_else(|| {
            ControlErrorV1::new(
                ControlErrorCodeV1::CanonicalProjectionMismatch,
                "validated finding has no triage subject",
            )
        })?;
        crate::storage::triage::create_suppression(
            self.require_pool()?,
            crate::storage::triage::FindingSuppressionWrite {
                finding_id: input.finding_id,
                subject: subject.clone(),
                kind,
                actor: triage_actor(principal),
                reason: input.reason,
                created_at: control_now()?,
                expires_at: input.expires_at,
                review_at: input.review_at,
            },
        )
        .await
        .map_err(control_error)?;
        self.get_finding(input.finding_id).await
    }

    #[cfg(feature = "storage")]
    async fn record_finding_correlation(
        &self,
        principal: &VerifiedControlPrincipal,
        engagement: &Engagement,
        input: FindingCorrelationInput,
    ) -> Result<FindingViewV1, ControlErrorV1> {
        let parent = self.authorize_finding_mutation(engagement, input.finding_id).await?;
        for contributor_id in &input.contributing_finding_ids {
            let contributor = self.authorize_finding_mutation(engagement, *contributor_id).await?;
            if contributor.row.project_id != parent.row.project_id {
                return Err(ControlErrorV1::new(
                    ControlErrorCodeV1::InvalidRequest,
                    "finding correlation contributors must belong to the parent project",
                ));
            }
        }
        let facets = input
            .facets
            .into_iter()
            .map(|facet| scorchkit_core::CorrelationKey::new(facet.namespace, facet.value))
            .collect();
        crate::storage::triage::record_correlation(
            self.require_pool()?,
            crate::storage::triage::FindingCorrelationWrite {
                finding_id: input.finding_id,
                contributing_finding_ids: input.contributing_finding_ids,
                evidence_ids: input.evidence_ids,
                facets,
                explanation: input.explanation,
                actor: triage_actor(principal),
                created_at: control_now()?,
            },
        )
        .await
        .map_err(control_error)?;
        self.get_finding(input.finding_id).await
    }

    #[cfg(feature = "storage")]
    async fn authorize_finding_mutation(
        &self,
        engagement: &Engagement,
        finding_id: Uuid,
    ) -> Result<crate::storage::findings::ValidatedFinding, ControlErrorV1> {
        authorize_control_state(engagement)?;
        let finding =
            crate::storage::findings::get_validated_finding(self.require_pool()?, finding_id)
                .await
                .map_err(control_error)?
                .ok_or_else(|| not_found("finding"))?;
        let scan_target = sqlx::query_scalar::<_, String>(
            "SELECT target_url FROM scan_records WHERE id = $1 AND project_id = $2",
        )
        .bind(finding.row.scan_id)
        .bind(finding.row.project_id)
        .fetch_optional(self.require_pool()?)
        .await
        .map_err(|error| {
            control_error(ScorchError::Database(format!(
                "load finding authorization target: {error}"
            )))
        })?
        .ok_or_else(|| {
            ControlErrorV1::new(
                ControlErrorCodeV1::CanonicalProjectionMismatch,
                "validated finding has no originating scan target",
            )
        })?;
        authorize_finding_target(engagement, &finding, &scan_target)?;
        Ok(finding)
    }

    #[cfg(feature = "storage")]
    fn require_pool(&self) -> Result<&PgPool, ControlErrorV1> {
        self.pool.as_ref().ok_or_else(storage_unavailable)
    }
}

fn validate_resolution_ceiling(
    config: &AppConfig,
    engagement: &Engagement,
    request: &mut ConfigurationResolutionRequestV1,
) -> Result<(), ControlErrorV1> {
    let ceiling = &mut request.ceiling;
    let capabilities: BTreeSet<_> =
        ceiling.capabilities.iter().copied().map(control_capability).collect();
    let effects: BTreeSet<_> = ceiling.effects.iter().copied().map(control_effect).collect();
    if !capabilities.is_subset(&engagement.policy.capabilities)
        || !effects.is_subset(&engagement.policy.effects)
    {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::ConfigurationWidening,
            "configuration ceiling exceeds engagement capability or effect grants",
        ));
    }
    let capability = capabilities.iter().next().copied();
    let effect = effects.iter().next().copied();
    if !ceiling.targets.is_empty() && (capability.is_none() || effect.is_none()) {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::InvalidRequest,
            "a nonempty target ceiling requires at least one capability and effect",
        ));
    }
    for target in &mut ceiling.targets {
        let policy_target = match target.kind {
            ControlTargetKindV1::Web => {
                let canonical = canonical_new_control_web_target(&target.value)?;
                let policy_target = PolicyTarget::web(&canonical).map_err(|_| {
                    ControlErrorV1::new(
                        ControlErrorCodeV1::InvalidRequest,
                        "configuration ceiling contains an invalid web target",
                    )
                })?;
                target.value = canonical;
                policy_target
            }
            ControlTargetKindV1::Source | ControlTargetKindV1::Artifact => {
                let path = PathBuf::from(&target.value);
                if !path.is_absolute() {
                    return Err(ControlErrorV1::new(
                        ControlErrorCodeV1::InvalidRequest,
                        "configuration source and artifact targets must be absolute",
                    ));
                }
                let policy_target = PolicyTarget::code(&path).map_err(|_| {
                    ControlErrorV1::new(
                        ControlErrorCodeV1::InvalidRequest,
                        "configuration source or artifact target cannot be resolved",
                    )
                })?;
                target.value = policy_target.to_string();
                policy_target
            }
        };
        engagement
            .authorize(
                policy_target,
                capability.ok_or_else(|| {
                    ControlErrorV1::new(
                        ControlErrorCodeV1::InvalidRequest,
                        "configuration target has no capability",
                    )
                })?,
                effect.ok_or_else(|| {
                    ControlErrorV1::new(
                        ControlErrorCodeV1::InvalidRequest,
                        "configuration target has no effect",
                    )
                })?,
            )
            .require()
            .map_err(|_| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::PolicyDenied,
                    "configuration target is outside the active engagement",
                )
            })?;
    }
    let known: BTreeSet<_> = module_views(config)?.into_iter().map(|module| module.id).collect();
    if ceiling.modules.iter().any(|module| !known.contains(module)) {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::InvalidRequest,
            "configuration ceiling contains an unknown application module",
        ));
    }
    let max_concurrent = usize::from(ceiling.budgets.max_concurrent_modules);
    if ceiling.budgets.timeout_seconds > config.scan.timeout_seconds
        || max_concurrent > config.scan.max_concurrent_modules
        || ceiling.budgets.max_result_bytes > config.control_api.max_response_bytes as u64
        || ceiling.budgets.max_event_bytes > config.control_api.max_event_bytes as u64
    {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::ConfigurationWidening,
            "configuration ceiling exceeds application hard limits",
        ));
    }
    Ok(())
}

const fn control_capability(capability: scorchkit_control::ControlCapabilityV1) -> Capability {
    match capability {
        scorchkit_control::ControlCapabilityV1::DastScan => Capability::DastScan,
        scorchkit_control::ControlCapabilityV1::CodeScan => Capability::CodeScan,
        scorchkit_control::ControlCapabilityV1::ExternalTool => Capability::ExternalTool,
        scorchkit_control::ControlCapabilityV1::ExtensionExecute => Capability::ExtensionExecute,
        scorchkit_control::ControlCapabilityV1::CredentialUse => Capability::CredentialUse,
        scorchkit_control::ControlCapabilityV1::Exploit => Capability::Exploit,
        scorchkit_control::ControlCapabilityV1::LocalState => Capability::LocalState,
        scorchkit_control::ControlCapabilityV1::ProviderRefresh => Capability::ProviderRefresh,
        scorchkit_control::ControlCapabilityV1::WebhookDelivery => Capability::WebhookDelivery,
    }
}

const fn control_effect(effect: scorchkit_control::ControlEffectV1) -> EffectClass {
    match effect {
        scorchkit_control::ControlEffectV1::Passive => EffectClass::Passive,
        scorchkit_control::ControlEffectV1::ActiveSafe => EffectClass::ActiveSafe,
        scorchkit_control::ControlEffectV1::Intrusive => EffectClass::Intrusive,
        scorchkit_control::ControlEffectV1::CredentialTest => EffectClass::CredentialTest,
        scorchkit_control::ControlEffectV1::Exploit => EffectClass::Exploit,
    }
}

fn engagement_view(
    engagement: &Engagement,
) -> Result<scorchkit_control::EngagementViewV1, ControlErrorV1> {
    let capabilities = engagement
        .policy
        .capabilities
        .iter()
        .copied()
        .map(enum_name)
        .collect::<Result<Vec<_>, _>>()?;
    let effects =
        engagement.policy.effects.iter().copied().map(enum_name).collect::<Result<Vec<_>, _>>()?;
    Ok(scorchkit_control::EngagementViewV1 {
        id: engagement.id,
        name: engagement.name.clone(),
        enabled: engagement.enabled,
        expires_at: engagement.expires_at,
        capabilities,
        effects,
    })
}

fn authorize_control_state(engagement: &Engagement) -> Result<(), ControlErrorV1> {
    if !engagement.policy.capabilities.contains(&Capability::LocalState)
        || !engagement.policy.effects.contains(&EffectClass::ActiveSafe)
    {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::PolicyDenied,
            "control local-state command requires local-state and active-safe grants",
        ));
    }
    Ok(())
}

#[cfg(feature = "storage")]
fn triage_actor(principal: &VerifiedControlPrincipal) -> scorchkit_core::TriageActor {
    scorchkit_core::TriageActor::new(
        scorchkit_core::TriageActorKind::Human,
        principal.projection.subject.clone(),
    )
}

#[cfg(feature = "storage")]
fn authorize_finding_target(
    engagement: &Engagement,
    finding: &crate::storage::findings::ValidatedFinding,
    scan_target: &str,
) -> Result<(), ControlErrorV1> {
    let record = finding
        .canonical
        .get("appsec")
        .cloned()
        .map(serde_json::from_value::<scorchkit_core::FindingRecordV2>)
        .transpose()
        .map_err(|_| {
            ControlErrorV1::new(
                ControlErrorCodeV1::CanonicalProjectionMismatch,
                "validated finding has an invalid canonical application-security record",
            )
        })?
        .ok_or_else(|| {
            ControlErrorV1::new(
                ControlErrorCodeV1::CanonicalProjectionMismatch,
                "validated finding has no canonical application-security record",
            )
        })?;
    let target = finding_location_policy_target(&record.location, scan_target)
        .or_else(|| policy_target_from_stored_value(scan_target))
        .ok_or_else(|| {
            ControlErrorV1::new(
                ControlErrorCodeV1::InvalidRequest,
                "finding has no policy-addressable canonical target",
            )
        })?;
    engagement
        .authorize(target, Capability::LocalState, EffectClass::ActiveSafe)
        .require()
        .map(|_| ())
        .map_err(|_| {
            ControlErrorV1::new(
                ControlErrorCodeV1::PolicyDenied,
                "active engagement does not authorize the finding target",
            )
        })
}

#[cfg(feature = "storage")]
fn finding_location_policy_target(
    location: &scorchkit_core::ObservationLocation,
    scan_target: &str,
) -> Option<PolicyTarget> {
    match location {
        scorchkit_core::ObservationLocation::Runtime { uri, .. } => PolicyTarget::web(uri).ok(),
        scorchkit_core::ObservationLocation::Source { path, .. } => {
            code_policy_target(path, scan_target)
        }
        scorchkit_core::ObservationLocation::Artifact { uri, .. } => {
            policy_target_from_stored_value(uri)
        }
        scorchkit_core::ObservationLocation::Legacy { value } => {
            policy_target_from_stored_value(value)
        }
        scorchkit_core::ObservationLocation::Package { .. } => None,
    }
}

#[cfg(feature = "storage")]
fn code_policy_target(path: &str, scan_target: &str) -> Option<PolicyTarget> {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        return PolicyTarget::code(&path).ok();
    }
    let root = stored_code_path(scan_target)?;
    let candidate = if root.is_dir() { root.join(path) } else { root.parent()?.join(path) };
    PolicyTarget::code(&candidate).ok()
}

#[cfg(feature = "storage")]
fn policy_target_from_stored_value(value: &str) -> Option<PolicyTarget> {
    let value = value.trim();
    if let Ok(target) = PolicyTarget::web(value) {
        return Some(target);
    }
    if let Some(cloud) = value.strip_prefix("cloud://") {
        return (!cloud.is_empty()).then(|| PolicyTarget::cloud(cloud));
    }
    if ["aws:", "gcp:", "azure:", "k8s:"].iter().any(|prefix| value.starts_with(prefix)) {
        return Some(PolicyTarget::cloud(value));
    }
    if let Some(network) =
        value.strip_prefix("infra://").or_else(|| value.strip_prefix("network://"))
    {
        return (!network.is_empty()).then(|| PolicyTarget::network(network));
    }
    if let Some(path) = stored_code_path(value) {
        return PolicyTarget::code(&path).ok();
    }
    is_network_literal(value).then(|| PolicyTarget::network(value))
}

#[cfg(feature = "storage")]
fn stored_code_path(value: &str) -> Option<PathBuf> {
    let path = if value.starts_with("file://") {
        Url::parse(value).ok()?.to_file_path().ok()?
    } else {
        PathBuf::from(value)
    };
    path.is_absolute().then_some(path)
}

#[cfg(feature = "storage")]
fn is_network_literal(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok()
        || value.parse::<SocketAddr>().is_ok()
        || value.split_once('/').is_some_and(|(address, prefix)| {
            let Ok(address) = address.parse::<IpAddr>() else {
                return false;
            };
            let Ok(prefix) = prefix.parse::<u8>() else {
                return false;
            };
            match address {
                IpAddr::V4(_) => prefix <= 32,
                IpAddr::V6(_) => prefix <= 128,
            }
        })
}

#[cfg(feature = "storage")]
fn authorize_control_target(engagement: &Engagement, target: &str) -> Result<(), ControlErrorV1> {
    let target = PolicyTarget::web(target).map_err(|_| {
        ControlErrorV1::new(
            ControlErrorCodeV1::InvalidRequest,
            "control request contains an invalid web target",
        )
    })?;
    engagement
        .authorize(target, Capability::LocalState, EffectClass::ActiveSafe)
        .require()
        .map(|_| ())
        .map_err(|_| {
            ControlErrorV1::new(
                ControlErrorCodeV1::PolicyDenied,
                "active engagement does not authorize the control target",
            )
        })
}

fn canonical_new_control_web_target(target: &str) -> Result<String, ControlErrorV1> {
    let policy_target = PolicyTarget::web(target).map_err(|_| {
        ControlErrorV1::new(
            ControlErrorCodeV1::InvalidRequest,
            "control request contains an invalid web target",
        )
    })?;
    let PolicyTarget::Web(url) = &policy_target else {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::Internal,
            "control web target normalization failed",
        ));
    };
    let (_, redacted_fields) = redact_url(url.as_str());
    if !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !redacted_fields.is_empty()
    {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::InvalidRequest,
            "control web targets cannot contain inline credentials, sensitive query values, or fragments",
        ));
    }
    Ok(policy_target.to_string())
}

fn authorize_job_target(
    engagement: &Engagement,
    job: &ScanJob,
    effect: EffectClass,
) -> Result<(), ControlErrorV1> {
    let target = PolicyTarget::web(&job.request.target).map_err(|_| {
        ControlErrorV1::new(
            ControlErrorCodeV1::CanonicalProjectionMismatch,
            "stored job target is invalid",
        )
    })?;
    engagement.authorize(target, Capability::DastScan, effect).require().map(|_| ()).map_err(|_| {
        ControlErrorV1::new(
            ControlErrorCodeV1::PolicyDenied,
            "active engagement no longer authorizes the job target",
        )
    })
}

fn validate_resumable_job_target(job: &ScanJob) -> Result<(), ControlErrorV1> {
    let canonical = canonical_new_control_web_target(&job.request.target).map_err(|_| {
        ControlErrorV1::new(
            ControlErrorCodeV1::CanonicalProjectionMismatch,
            "stored job target is not safe to resume",
        )
    })?;
    if canonical != job.request.target {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::CanonicalProjectionMismatch,
            "stored job target is not canonical",
        ));
    }
    Ok(())
}

fn authorize_job_cancellation(
    engagement: &Engagement,
    job: &ScanJob,
) -> Result<(), ControlErrorV1> {
    let target = PolicyTarget::web(&job.request.target).map_err(|_| {
        ControlErrorV1::new(
            ControlErrorCodeV1::CanonicalProjectionMismatch,
            "stored job target is invalid",
        )
    })?;
    engagement
        .authorize(target, Capability::LocalState, EffectClass::ActiveSafe)
        .require()
        .map(|_| ())
        .map_err(|_| {
            ControlErrorV1::new(
                ControlErrorCodeV1::PolicyDenied,
                "active engagement does not authorize cancellation for the job target",
            )
        })
}

fn profile_effect(profile: &str) -> Result<EffectClass, ControlErrorV1> {
    match profile {
        "quick" => Ok(EffectClass::ActiveSafe),
        "standard" | "thorough" => Ok(EffectClass::Intrusive),
        "pentest" => Ok(EffectClass::Exploit),
        _ => Err(ControlErrorV1::new(
            ControlErrorCodeV1::CanonicalProjectionMismatch,
            "stored job has an unknown profile",
        )),
    }
}

fn job_view(job: &ScanJob) -> Result<JobViewV1, ControlErrorV1> {
    Ok(JobViewV1 {
        id: job.id,
        root_job_id: job.root_job_id,
        parent_job_id: job.parent_job_id,
        attempt: job.attempt,
        state: job.state.as_str().to_string(),
        revision: job.revision,
        target: safe_stored_web_projection(&job.request.target, "job")?,
        profile: job.request.profile.clone(),
        progress: JobProgressViewV1 {
            total_modules: u32::try_from(job.progress.total_modules).map_err(|_| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::LimitExceeded,
                    "job total module count exceeds v1",
                )
            })?,
            active_modules: job.progress.active_modules.clone(),
            completed_modules: job.progress.completed_modules.clone(),
            skipped_modules: job.progress.skipped_modules.clone(),
            failed_modules: job.progress.failed_modules.clone(),
            finding_count: u32::try_from(job.progress.findings.len()).map_err(|_| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::LimitExceeded,
                    "job finding count exceeds v1",
                )
            })?,
        },
        error: job.error.as_deref().map(redact_text),
        created_at: job.created_at,
        updated_at: job.updated_at,
        finished_at: job.finished_at,
    })
}

fn module_views(config: &AppConfig) -> Result<Vec<ModuleViewV1>, ControlErrorV1> {
    let mut modules = Vec::new();
    for module in crate::runner::orchestrator::application_modules() {
        let descriptor = module.descriptor();
        modules.push(ModuleViewV1 {
            id: descriptor.id.to_string(),
            family: "web".to_string(),
            name: descriptor.name.to_string(),
            description: descriptor.description.to_string(),
            security_domain: enum_name(descriptor.adapter.security_domain)?,
            lifecycle_stage: enum_name(descriptor.adapter.lifecycle_stage)?,
            strongest_effect: enum_name(descriptor.adapter.strongest_effect)?,
            trust: enum_name(descriptor.adapter.trust)?,
            runtime: enum_name(descriptor.adapter.runtime)?,
            requires_external_tool: descriptor.requires_external_tool,
            required_tool: descriptor.required_tool.map(str::to_string),
        });
    }
    if !config.extensions.manifests.is_empty() {
        let engagement = config.engagement.as_ref().ok_or_else(|| {
            ControlErrorV1::new(
                ControlErrorCodeV1::PolicyDenied,
                "configured extension catalog has no active engagement",
            )
        })?;
        for manifest_path in &config.extensions.manifests {
            let loaded = crate::extension::LoadedExtension::load_for_catalog(
                &config.extensions,
                engagement,
                manifest_path,
            )
            .map_err(|_| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::PolicyDenied,
                    "configured extension registration is invalid or unauthorized",
                )
            })?;
            push_extension_view(&mut modules, loaded)?;
        }
    }
    if config.extensions.lifecycle_root.is_some() {
        let engagement = config.engagement.as_ref().ok_or_else(|| {
            ControlErrorV1::new(
                ControlErrorCodeV1::PolicyDenied,
                "configured extension lifecycle has no active engagement",
            )
        })?;
        let active = crate::extension::CatalogLifecycle::new(&config.extensions, engagement)
            .load_active()
            .map_err(|_| {
                ControlErrorV1::new(
                    ControlErrorCodeV1::PolicyDenied,
                    "configured extension lifecycle is invalid or unauthorized",
                )
            })?;
        for loaded in active {
            push_extension_view(&mut modules, loaded)?;
        }
    }
    for module in crate::runner::code_orchestrator::application_code_modules() {
        let descriptor = module.descriptor();
        modules.push(ModuleViewV1 {
            id: descriptor.id.to_string(),
            family: "code".to_string(),
            name: descriptor.name.to_string(),
            description: descriptor.description.to_string(),
            security_domain: enum_name(descriptor.adapter.security_domain)?,
            lifecycle_stage: enum_name(descriptor.adapter.lifecycle_stage)?,
            strongest_effect: enum_name(descriptor.adapter.strongest_effect)?,
            trust: enum_name(descriptor.adapter.trust)?,
            runtime: enum_name(descriptor.adapter.runtime)?,
            requires_external_tool: descriptor.requires_external_tool,
            required_tool: descriptor.required_tool.map(str::to_string),
        });
    }
    modules.sort_by(|left, right| (&left.family, &left.id).cmp(&(&right.family, &right.id)));
    Ok(modules)
}

fn push_extension_view(
    modules: &mut Vec<ModuleViewV1>,
    loaded: crate::extension::LoadedExtension,
) -> Result<(), ControlErrorV1> {
    if modules.iter().any(|module| module.id == loaded.manifest.id) {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::InvalidRequest,
            "configured extension identity duplicates an application module",
        ));
    }
    modules.push(ModuleViewV1 {
        id: loaded.manifest.id,
        family: "web".to_string(),
        name: loaded.manifest.name,
        description: loaded.manifest.description,
        security_domain: enum_name(loaded.manifest.adapter.security_domain)?,
        lifecycle_stage: enum_name(loaded.manifest.adapter.lifecycle_stage)?,
        strongest_effect: enum_name(loaded.manifest.adapter.strongest_effect)?,
        trust: enum_name(scorchkit_core::AdapterTrust::ThirdParty)?,
        runtime: enum_name(scorchkit_core::AdapterRuntime::WasmWorker)?,
        requires_external_tool: false,
        required_tool: None,
    });
    Ok(())
}

fn enum_name(value: impl serde::Serialize) -> Result<String, ControlErrorV1> {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .ok_or_else(|| {
            ControlErrorV1::new(ControlErrorCodeV1::Internal, "failed to project a control enum")
        })
}

fn paginate_modules(
    modules: Vec<ModuleViewV1>,
    family: Option<&str>,
    page: &PageRequestV1,
    configured_maximum: u16,
) -> Result<PageV1<ModuleViewV1>, ControlErrorV1> {
    validate_page(page, configured_maximum)?;
    if let Some(family) = family {
        if !matches!(family, "web" | "code") {
            return Err(ControlErrorV1::new(
                ControlErrorCodeV1::InvalidRequest,
                "control module family must be web or code",
            ));
        }
    }
    let filtered: Vec<_> = modules
        .into_iter()
        .filter(|module| family.is_none_or(|family| module.family == family))
        .collect();
    let cursor = page.cursor.as_deref().map(decode_module_cursor).transpose()?;
    let start = cursor.map_or(Ok(0), |cursor| {
        filtered
            .iter()
            .position(|module| (module.family.as_str(), module.id.as_str()) == cursor)
            .map(|index| index + 1)
            .ok_or_else(|| invalid_cursor("module"))
    })?;
    let limit = usize::from(page.limit);
    let items: Vec<_> = filtered.iter().skip(start).take(limit).cloned().collect();
    let next_cursor = (start + items.len() < filtered.len())
        .then(|| items.last().map(encode_module_cursor))
        .flatten();
    Ok(PageV1 { items, next_cursor })
}

fn validate_page(page: &PageRequestV1, configured_maximum: u16) -> Result<(), ControlErrorV1> {
    page.validate()?;
    if page.limit > configured_maximum {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::LimitExceeded,
            format!("control page exceeds the configured {configured_maximum}-item limit"),
        ));
    }
    Ok(())
}

fn encode_uuid_cursor(id: Uuid) -> String {
    format!("v1:{id}")
}

fn decode_uuid_cursor(cursor: &str) -> Result<Uuid, ControlErrorV1> {
    cursor
        .strip_prefix("v1:")
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(|| invalid_cursor("resource"))
}

fn encode_module_cursor(module: &ModuleViewV1) -> String {
    format!("v1:{}:{}", module.family, module.id)
}

fn decode_module_cursor(cursor: &str) -> Result<(&str, &str), ControlErrorV1> {
    let value = cursor.strip_prefix("v1:").ok_or_else(|| invalid_cursor("module"))?;
    value.split_once(':').ok_or_else(|| invalid_cursor("module"))
}

fn invalid_cursor(resource: &str) -> ControlErrorV1 {
    ControlErrorV1::new(
        ControlErrorCodeV1::InvalidRequest,
        format!("control {resource} cursor is invalid or no longer present"),
    )
}

#[cfg(feature = "storage")]
fn project_view(project: crate::storage::models::Project) -> ProjectViewV1 {
    ProjectViewV1 {
        id: project.id,
        name: project.name,
        description: project.description,
        created_at: project.created_at,
        updated_at: project.updated_at,
    }
}

#[cfg(feature = "storage")]
fn target_view(
    target: crate::storage::models::ProjectTarget,
) -> Result<TargetViewV1, ControlErrorV1> {
    let url = safe_stored_web_projection(&target.url, "project target")?;
    Ok(TargetViewV1 {
        id: target.id,
        project_id: target.project_id,
        url,
        label: target.label,
        created_at: target.created_at,
    })
}

fn safe_stored_web_projection(target: &str, resource: &str) -> Result<String, ControlErrorV1> {
    let policy_target = PolicyTarget::web(target).map_err(|_| {
        ControlErrorV1::new(
            ControlErrorCodeV1::CanonicalProjectionMismatch,
            format!("stored {resource} is not a valid web URL"),
        )
    })?;
    let PolicyTarget::Web(mut url) = policy_target else {
        return Err(ControlErrorV1::new(
            ControlErrorCodeV1::Internal,
            "stored web target normalization failed",
        ));
    };
    if !url.username().is_empty() {
        url.set_username("REDACTED").map_err(|()| {
            ControlErrorV1::new(
                ControlErrorCodeV1::CanonicalProjectionMismatch,
                "stored web target user information cannot be redacted",
            )
        })?;
    }
    if url.password().is_some() {
        url.set_password(Some("REDACTED")).map_err(|()| {
            ControlErrorV1::new(
                ControlErrorCodeV1::CanonicalProjectionMismatch,
                "stored web target password cannot be redacted",
            )
        })?;
    }
    url.set_fragment(None);
    Ok(redact_url(url.as_str()).0)
}

#[cfg(feature = "storage")]
fn finding_view(
    finding: crate::storage::findings::ValidatedFinding,
) -> Result<FindingViewV1, ControlErrorV1> {
    let projection = finding.triage.ok_or_else(|| {
        ControlErrorV1::new(
            ControlErrorCodeV1::CanonicalProjectionMismatch,
            "validated finding has no triage projection",
        )
    })?;
    let subject = finding.triage_subject.ok_or_else(|| {
        ControlErrorV1::new(
            ControlErrorCodeV1::CanonicalProjectionMismatch,
            "validated finding has no triage subject",
        )
    })?;
    let active_suppression_ids = projection.active_suppression_ids(&subject, control_now()?);
    let transitions = projection
        .history
        .transitions
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            ControlErrorV1::new(
                ControlErrorCodeV1::Internal,
                "failed to serialize validated finding transitions",
            )
        })?;
    let correlations = projection
        .correlations
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            ControlErrorV1::new(
                ControlErrorCodeV1::Internal,
                "failed to serialize validated finding correlations",
            )
        })?;
    let suppressions = projection
        .suppressions
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            ControlErrorV1::new(
                ControlErrorCodeV1::Internal,
                "failed to serialize validated finding suppressions",
            )
        })?;
    let triage = FindingTriageViewV1 {
        schema: projection.schema,
        current_state: projection.history.current_state.as_str().to_string(),
        subject: FindingTriageSubjectViewV1 {
            project_identity: subject.project_identity,
            finding_identity: subject.finding_identity,
            rule_identity: subject.rule_identity,
            target_identity: subject.target_identity,
        },
        transitions,
        correlations,
        suppressions,
        active_suppression_ids,
    };
    Ok(FindingViewV1 {
        id: finding.row.id,
        project_id: finding.row.project_id,
        scan_id: finding.row.scan_id,
        fingerprint: finding.row.fingerprint,
        identity_schema: finding.row.identity_schema,
        stable_identity: finding.row.stable_identity,
        correlation_keys: finding.row.correlation_keys,
        status: finding.row.status,
        status_note: finding.row.status_note.as_deref().map(redact_text),
        seen_count: u32::try_from(finding.row.seen_count).map_err(|_| {
            ControlErrorV1::new(
                ControlErrorCodeV1::CanonicalProjectionMismatch,
                "validated finding has an invalid seen count",
            )
        })?,
        first_seen: finding.row.first_seen,
        last_seen: finding.row.last_seen,
        found_at: finding.row.found_at,
        canonical: finding.canonical,
        triage: Box::new(triage),
    })
}

fn model_readiness_view(readiness: scorchkit_core::ModelReadiness) -> ModelReadinessViewV1 {
    ModelReadinessViewV1 {
        role: readiness.role.as_str().to_string(),
        provider: readiness.provider,
        model: readiness.model,
        execution_location: readiness
            .execution_location
            .map(|location| location.as_str().to_string()),
        state: match readiness.state {
            scorchkit_core::ModelReadinessState::Disabled => "disabled",
            scorchkit_core::ModelReadinessState::Unconfigured => "unconfigured",
            scorchkit_core::ModelReadinessState::Invalid => "invalid",
            scorchkit_core::ModelReadinessState::Unavailable => "unavailable",
            scorchkit_core::ModelReadinessState::EvaluationRequired => "evaluation_required",
            scorchkit_core::ModelReadinessState::Ready => "ready",
        }
        .to_string(),
        reason: readiness.reason,
    }
}

#[cfg(feature = "storage")]
fn evidence_view(evidence: crate::storage::findings::ValidatedEvidence) -> EvidenceViewV1 {
    EvidenceViewV1 {
        id: evidence.row.id,
        finding_id: evidence.row.tracked_finding_id,
        scan_id: evidence.row.scan_id,
        evidence_schema: evidence.row.evidence_schema,
        evidence_identity: evidence.row.evidence_identity,
        canonical: evidence.canonical,
    }
}

#[cfg(feature = "storage")]
fn nonnegative_count(value: i64, resource: &str) -> Result<u32, ControlErrorV1> {
    u32::try_from(value).map_err(|_| {
        ControlErrorV1::new(
            ControlErrorCodeV1::CanonicalProjectionMismatch,
            format!("control {resource} count is outside the v1 range"),
        )
    })
}

#[cfg(feature = "storage")]
fn not_found(resource: &str) -> ControlErrorV1 {
    ControlErrorV1::new(ControlErrorCodeV1::NotFound, format!("control {resource} was not found"))
}

fn storage_unavailable() -> ControlErrorV1 {
    ControlErrorV1::new(
        ControlErrorCodeV1::StorageUnavailable,
        "control operation requires configured durable storage",
    )
}

fn control_error(error: ScorchError) -> ControlErrorV1 {
    let code = match &error {
        ScorchError::Policy(_) => ControlErrorCodeV1::PolicyDenied,
        ScorchError::InvalidTarget { .. } | ScorchError::Config(_) => {
            ControlErrorCodeV1::InvalidRequest
        }
        ScorchError::Job(message) if message.contains("cursor was not found") => {
            ControlErrorCodeV1::InvalidRequest
        }
        ScorchError::Job(message) if message.contains("was not found") => {
            ControlErrorCodeV1::NotFound
        }
        ScorchError::Job(_) => ControlErrorCodeV1::Conflict,
        ScorchError::Database(message)
            if message.starts_with("canonical projection mismatch:")
                || message.starts_with("canonical triage projection mismatch:") =>
        {
            ControlErrorCodeV1::CanonicalProjectionMismatch
        }
        ScorchError::Database(message) if message.contains("cursor was not found") => {
            ControlErrorCodeV1::InvalidRequest
        }
        ScorchError::Database(message) if message.contains("was not found") => {
            ControlErrorCodeV1::NotFound
        }
        ScorchError::Database(message) if message.contains("exceed") => {
            ControlErrorCodeV1::LimitExceeded
        }
        _ => ControlErrorCodeV1::Internal,
    };
    let message = match error {
        ScorchError::Policy(_) => "control operation was denied by engagement policy".to_string(),
        ScorchError::InvalidTarget { .. } => {
            "control request contains an invalid target".to_string()
        }
        ScorchError::Database(message)
            if message.starts_with("canonical projection mismatch:")
                || message.starts_with("canonical triage projection mismatch:") =>
        {
            "control durable canonical projection failed validation".to_string()
        }
        ScorchError::Job(message) | ScorchError::Database(message)
            if message.contains("cursor was not found") =>
        {
            "control resource cursor is invalid or no longer present".to_string()
        }
        ScorchError::Database(message) if message.contains("was not found") => {
            "control durable resource was not found".to_string()
        }
        ScorchError::Database(message) if message.contains("exceed") => {
            "control durable result exceeds its configured limit".to_string()
        }
        ScorchError::Database(_) => "control durable storage operation failed".to_string(),
        other => redact_text(&other.to_string()),
    };
    ControlErrorV1::new(code, message)
}

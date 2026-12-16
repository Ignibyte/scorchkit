//! Application-owned scan job service over package-owned lifecycle contracts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use scorchkit_time::UtcTimestamp;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::config::AppConfig;
use crate::engine::error::{Result, ScorchError};
use crate::engine::finding::Finding;
use crate::engine::scan_result::{ScanResult, ScanSummary};
use crate::engine::target::Target;
use crate::facade::Engine;
use crate::runner::job_executor::CancellationToken;
use crate::runner::orchestrator::Orchestrator;
use crate::webhooks::WebhookService;

use scorchkit_executor::integration::{lease_deadline, normalize_job_progress, transition_job};
pub use scorchkit_executor::job::{
    DastJobRequest, InMemoryJobStore, JobProgressSink, JobProgressUpdate, JobStore, ScanJob,
    ScanJobAuditEvent, ScanJobProgress, ScanJobState,
};

const MAX_CAS_ATTEMPTS: usize = 32;
const PROGRESS_CHANNEL_CAPACITY: usize = 512;
const HEARTBEAT_MILLISECONDS: u64 = 500;
const LEASE_REFRESH_TICKS: u8 = 10;

#[derive(Clone)]
struct ChannelProgressSink {
    sender: mpsc::Sender<JobProgressUpdate>,
}

impl JobProgressSink for ChannelProgressSink {
    fn publish(&self, update: JobProgressUpdate) -> Result<()> {
        self.sender.try_send(update).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => ScorchError::Job(format!(
                "scan job progress exceeded the bounded {PROGRESS_CHANNEL_CAPACITY}-update buffer"
            )),
            mpsc::error::TrySendError::Closed(_) => {
                ScorchError::Job("scan job progress writer stopped".to_string())
            }
        })
    }
}

struct ActiveRunGuard {
    id: Uuid,
    active: Arc<StdMutex<HashMap<Uuid, CancellationToken>>>,
    cancellation: CancellationToken,
    heartbeat_stop: Option<CancellationToken>,
}

impl ActiveRunGuard {
    const fn new(
        id: Uuid,
        active: Arc<StdMutex<HashMap<Uuid, CancellationToken>>>,
        cancellation: CancellationToken,
    ) -> Self {
        Self { id, active, cancellation, heartbeat_stop: None }
    }

    fn track_heartbeat(&mut self, stop: CancellationToken) {
        self.heartbeat_stop = Some(stop);
    }
}

impl Drop for ActiveRunGuard {
    fn drop(&mut self) {
        self.cancellation.cancel();
        if let Some(stop) = &self.heartbeat_stop {
            stop.cancel();
        }
        self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&self.id);
    }
}

/// DAST job control plane shared by CLI and MCP adapters.
#[derive(Clone)]
pub struct ScanJobService {
    config: Arc<AppConfig>,
    store: Arc<dyn JobStore>,
    active: Arc<StdMutex<HashMap<Uuid, CancellationToken>>>,
    owner_id: Uuid,
    webhooks: Option<Arc<WebhookService>>,
}

impl ScanJobService {
    /// Build a service over an arbitrary job store.
    #[must_use]
    pub fn new(config: Arc<AppConfig>, store: Arc<dyn JobStore>) -> Self {
        Self {
            config,
            store,
            active: Arc::new(StdMutex::new(HashMap::new())),
            owner_id: Uuid::new_v4(),
            webhooks: None,
        }
    }

    /// Attach durable webhook enqueueing to every job-owned orchestrator.
    #[must_use]
    pub fn with_webhooks(mut self, webhooks: Arc<WebhookService>) -> Self {
        self.webhooks = Some(webhooks);
        self
    }

    /// Build a process-local service suitable for stateless MCP.
    #[must_use]
    pub fn in_memory(config: Arc<AppConfig>) -> Self {
        Self::new(config, Arc::new(InMemoryJobStore::new()))
    }

    /// Borrow the configured store.
    #[must_use]
    pub fn store(&self) -> &Arc<dyn JobStore> {
        &self.store
    }

    /// Validate, authorize, and persist a queued job before execution.
    ///
    /// # Errors
    ///
    /// Returns an error when policy denies the request or the store cannot persist it.
    pub async fn submit(&self, request: DastJobRequest) -> Result<ScanJob> {
        self.authorize_request(&request)?;
        let job = ScanJob::new(request, self.owner_id);
        self.store.create(&job).await?;
        Ok(job)
    }

    /// Load one job or return a typed lifecycle error.
    ///
    /// # Errors
    ///
    /// Returns an error when storage fails or the job does not exist.
    pub async fn get(&self, id: Uuid) -> Result<ScanJob> {
        self.store
            .get(id)
            .await?
            .ok_or_else(|| ScorchError::Job(format!("scan job {id} was not found")))
    }

    /// List at most 1,000 jobs in deterministic creation order.
    ///
    /// # Errors
    ///
    /// Returns an error when storage cannot list the jobs.
    pub async fn list(&self) -> Result<Vec<ScanJob>> {
        self.store.list().await
    }

    /// List one bounded stable page after an optional job cursor.
    ///
    /// # Errors
    ///
    /// Returns an error when the cursor is unknown, the limit is invalid, or storage fails.
    pub async fn list_page(&self, after: Option<Uuid>, limit: usize) -> Result<Vec<ScanJob>> {
        self.store.list_page(after, limit).await
    }

    /// Execute one queued DAST job in the current task.
    ///
    /// The caller owns process lifetime. MCP may spawn this future; CLI runs it in the foreground.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid lifecycle state, changed authorization, scanner failure, or
    /// durable progress failure. Failures after execution starts are committed to the job when the
    /// store remains available.
    pub async fn run(&self, id: Uuid) -> Result<ScanJob> {
        let queued = self.get(id).await?;
        if queued.state != ScanJobState::Queued {
            return Err(ScorchError::Job(format!(
                "scan job {id} is {}, expected queued",
                queued.state.as_str()
            )));
        }
        if queued.owner_id != Some(self.owner_id) {
            return Err(ScorchError::Job(format!("scan job {id} is owned by another process")));
        }
        self.authorize_request(&queued.request)?;
        let recovered_findings = queued.progress.findings.clone();
        let recovered_modules = queued.progress.completed_modules.clone();

        let mut orchestrator = self.orchestrator_for(&queued)?;

        let total_modules =
            queued.progress.completed_modules.len().saturating_add(orchestrator.module_count());
        let cancellation = CancellationToken::new();
        let mut run_guard = self.acquire_active_run(id, cancellation.clone())?;

        self.mutate(id, |job| {
            transition_job(job, ScanJobState::Running, UtcTimestamp::now())?;
            job.progress.total_modules = total_modules;
            job.lease_expires_at = Some(lease_deadline());
            Ok(())
        })
        .await?;

        let (sender, receiver) = mpsc::channel(PROGRESS_CHANNEL_CAPACITY);
        orchestrator.set_job_progress_sink(Arc::new(ChannelProgressSink { sender }));
        let writer_service = self.clone();
        let writer_cancellation = cancellation.clone();
        let writer = tokio::spawn(async move {
            let result = writer_service.persist_progress(id, receiver).await;
            if result.is_err() {
                writer_cancellation.cancel();
            }
            result
        });
        let heartbeat_stop = CancellationToken::new();
        run_guard.track_heartbeat(heartbeat_stop.clone());
        let heartbeat_service = self.clone();
        let heartbeat_cancellation = cancellation.clone();
        let heartbeat_stop_task = heartbeat_stop.clone();
        let heartbeat = tokio::spawn(async move {
            heartbeat_service.heartbeat(id, heartbeat_cancellation, heartbeat_stop_task).await
        });

        let scan_result = orchestrator.run_with_cancellation(true, &cancellation).await;
        drop(orchestrator);
        if let Err(error) = Self::finish_control_tasks(writer, heartbeat_stop, heartbeat).await {
            return self.finish_failed(id, error.to_string()).await;
        }
        self.finish_scan(id, scan_result, recovered_findings, recovered_modules).await
    }

    fn acquire_active_run(
        &self,
        id: Uuid,
        cancellation: CancellationToken,
    ) -> Result<ActiveRunGuard> {
        let mut active = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if active.contains_key(&id) {
            return Err(ScorchError::Job(format!(
                "scan job {id} is already running in this process"
            )));
        }
        active.insert(id, cancellation.clone());
        drop(active);
        Ok(ActiveRunGuard::new(id, Arc::clone(&self.active), cancellation))
    }

    /// Request cancellation. Repeated requests while cancellation is pending or complete are safe.
    ///
    /// # Errors
    ///
    /// Returns an error when the job cannot be loaded, persisted, or legally cancelled.
    pub async fn cancel(&self, id: Uuid) -> Result<ScanJob> {
        let cancelling = self.persist_cancellation(id).await?;
        let active_token =
            self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&id).cloned();
        if let Some(token) = active_token {
            token.cancel();
        }
        Ok(cancelling)
    }

    /// Mark every abandoned nonterminal job as interrupted and retain its durable progress.
    ///
    /// # Errors
    ///
    /// Returns an error when storage cannot list or update an abandoned job.
    pub async fn recover_interrupted(&self) -> Result<Vec<ScanJob>> {
        let jobs = self.store.list_recoverable(UtcTimestamp::now()).await?;
        let ids: Vec<_> = jobs.into_iter().map(|job| job.id).collect();
        self.recover_interrupted_ids(&ids).await
    }

    /// Mark only the named abandoned jobs as interrupted.
    ///
    /// Callers that apply a command-specific authorization filter use this exact-set seam so a
    /// newly recoverable job cannot enter the mutation batch after authorization.
    pub(crate) async fn recover_interrupted_ids(&self, ids: &[Uuid]) -> Result<Vec<ScanJob>> {
        let mut recovered = Vec::new();
        for id in ids {
            if let Some(interrupted) = self.try_recover(*id).await? {
                recovered.push(interrupted);
            }
        }
        Ok(recovered)
    }

    /// Create a queued successor for one interrupted attempt after reauthorization.
    ///
    /// # Errors
    ///
    /// Returns an error when the prior attempt is not interrupted, authorization changed, or the
    /// successor cannot be persisted.
    pub async fn resume(&self, id: Uuid) -> Result<ScanJob> {
        let interrupted = self.get(id).await?;
        if interrupted.state != ScanJobState::Interrupted {
            return Err(ScorchError::Job(format!(
                "scan job {id} is {}, expected interrupted",
                interrupted.state.as_str()
            )));
        }
        self.authorize_request(&interrupted.request)?;
        let successor = ScanJob::successor(&interrupted, self.owner_id);
        self.store.create(&successor).await?;
        Ok(successor)
    }

    fn orchestrator_for(&self, job: &ScanJob) -> Result<Orchestrator> {
        let engine = Engine::for_engagement(
            Arc::clone(&self.config),
            Arc::new(job.request.engagement.clone()),
        );
        let ctx = engine.dast_context(&job.request.target, &job.request.profile)?;
        if let Some(webhooks) = &self.webhooks {
            ctx.events.add_durable_sink(webhooks.sink(job.request.engagement.clone()));
        }
        let mut orchestrator = Orchestrator::new(ctx);
        orchestrator.register_default_modules();
        orchestrator.apply_selection(&job.request.profile, job.request.modules.as_deref());
        let mut excluded = job.request.skip.clone();
        excluded.extend(job.progress.completed_modules.iter().cloned());
        if !excluded.is_empty() {
            orchestrator.exclude_by_ids(&excluded);
        }
        Ok(orchestrator)
    }

    async fn finish_control_tasks(
        writer: JoinHandle<Result<()>>,
        heartbeat_stop: CancellationToken,
        heartbeat: JoinHandle<Result<()>>,
    ) -> Result<()> {
        let progress_result = writer
            .await
            .map_err(|error| ScorchError::Job(format!("scan job progress task failed: {error}")))
            .and_then(std::convert::identity);
        heartbeat_stop.cancel();
        let heartbeat_result = heartbeat
            .await
            .map_err(|error| ScorchError::Job(format!("scan job heartbeat task failed: {error}")))
            .and_then(std::convert::identity);
        progress_result?;
        heartbeat_result
    }

    async fn finish_scan(
        &self,
        id: Uuid,
        scan_result: Result<ScanResult>,
        recovered_findings: Vec<Finding>,
        recovered_modules: Vec<String>,
    ) -> Result<ScanJob> {
        match scan_result {
            Ok(mut result) => {
                result.findings.splice(0..0, recovered_findings);
                for module in recovered_modules.into_iter().rev() {
                    if !result.modules_run.contains(&module) {
                        result.modules_run.insert(0, module);
                    }
                }
                result.summary = ScanSummary::from_findings(&result.findings);
                self.mutate(id, |job| {
                    if job.state == ScanJobState::Cancelling {
                        transition_job(job, ScanJobState::Cancelled, UtcTimestamp::now())?;
                        job.error = Some("cancelled before successful job commit".to_string());
                    } else {
                        transition_job(job, ScanJobState::Succeeded, UtcTimestamp::now())?;
                        job.result = Some(result.clone());
                        job.error = None;
                    }
                    job.owner_id = None;
                    job.lease_expires_at = None;
                    Ok(())
                })
                .await
            }
            Err(ScorchError::Cancelled { reason }) => {
                self.mutate(id, |job| {
                    if job.state == ScanJobState::Running {
                        transition_job(job, ScanJobState::Cancelling, UtcTimestamp::now())?;
                    }
                    transition_job(job, ScanJobState::Cancelled, UtcTimestamp::now())?;
                    job.error = Some(reason.clone());
                    job.owner_id = None;
                    job.lease_expires_at = None;
                    Ok(())
                })
                .await
            }
            Err(error) => self.finish_failed(id, error.to_string()).await,
        }
    }

    fn authorize_request(&self, request: &DastJobRequest) -> Result<()> {
        let current = self.config.engagement.as_ref().ok_or_else(|| {
            ScorchError::Job("scan job requires current engagement authorization".to_string())
        })?;
        if current != &request.engagement {
            return Err(ScorchError::Job(
                "stored scan job engagement does not match the current engagement".to_string(),
            ));
        }
        let target = Target::parse(&request.target)?;
        if !target.url.username().is_empty() || target.url.password().is_some() {
            return Err(ScorchError::Job(
                "scan job target URLs must not contain embedded credentials".to_string(),
            ));
        }
        let engine = Engine::new(Arc::clone(&self.config));
        let _authorized_context = engine.dast_context(&request.target, &request.profile)?;
        Ok(())
    }

    async fn persist_progress(
        &self,
        id: Uuid,
        mut receiver: mpsc::Receiver<JobProgressUpdate>,
    ) -> Result<()> {
        while let Some(update) = receiver.recv().await {
            self.mutate(id, |job| {
                if !matches!(job.state, ScanJobState::Running | ScanJobState::Cancelling) {
                    return Err(ScorchError::Job(format!(
                        "scan job {id} cannot accept progress while {}",
                        job.state.as_str()
                    )));
                }
                match &update {
                    JobProgressUpdate::Started { module_id } => {
                        if !job.progress.active_modules.contains(module_id) {
                            job.progress.active_modules.push(module_id.clone());
                        }
                    }
                    JobProgressUpdate::Completed { module_id, findings } => {
                        job.progress.active_modules.retain(|active| active != module_id);
                        if !job.progress.completed_modules.contains(module_id) {
                            job.progress.completed_modules.push(module_id.clone());
                            job.progress.findings.extend(findings.clone());
                        }
                    }
                    JobProgressUpdate::Skipped { module_id } => {
                        job.progress.active_modules.retain(|active| active != module_id);
                        if !job.progress.skipped_modules.contains(module_id) {
                            job.progress.skipped_modules.push(module_id.clone());
                        }
                    }
                    JobProgressUpdate::Failed { module_id } => {
                        job.progress.active_modules.retain(|active| active != module_id);
                        if !job.progress.failed_modules.contains(module_id) {
                            job.progress.failed_modules.push(module_id.clone());
                        }
                    }
                }
                normalize_job_progress(&mut job.progress);
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    async fn finish_failed(&self, id: Uuid, error: String) -> Result<ScanJob> {
        for _ in 0..MAX_CAS_ATTEMPTS {
            let mut candidate = self.get(id).await?;
            if candidate.state.is_terminal() {
                return Ok(candidate);
            }
            if !matches!(candidate.state, ScanJobState::Running | ScanJobState::Cancelling) {
                return Err(ScorchError::Job(format!(
                    "scan job {id} cannot fail while {}",
                    candidate.state.as_str()
                )));
            }
            let expected_revision = candidate.revision;
            transition_job(&mut candidate, ScanJobState::Failed, UtcTimestamp::now())?;
            candidate.error = Some(error.clone());
            candidate.owner_id = None;
            candidate.lease_expires_at = None;
            candidate.revision = candidate
                .revision
                .checked_add(1)
                .ok_or_else(|| ScorchError::Job(format!("scan job {id} revision overflow")))?;
            candidate.updated_at = UtcTimestamp::now();
            if self.store.compare_and_swap(expected_revision, &candidate).await? {
                return Ok(candidate);
            }
        }
        Err(ScorchError::Job(format!(
            "scan job {id} failure commit exceeded {MAX_CAS_ATTEMPTS} revision conflicts"
        )))
    }

    async fn persist_cancellation(&self, id: Uuid) -> Result<ScanJob> {
        for _ in 0..MAX_CAS_ATTEMPTS {
            let mut candidate = self.get(id).await?;
            match candidate.state {
                ScanJobState::Cancelling | ScanJobState::Cancelled => return Ok(candidate),
                ScanJobState::Queued => {
                    transition_job(&mut candidate, ScanJobState::Cancelled, UtcTimestamp::now())?;
                    candidate.owner_id = None;
                    candidate.lease_expires_at = None;
                }
                ScanJobState::Running => {
                    transition_job(&mut candidate, ScanJobState::Cancelling, UtcTimestamp::now())?;
                }
                state => {
                    return Err(ScorchError::Job(format!(
                        "scan job {id} is {} and cannot be cancelled",
                        state.as_str()
                    )));
                }
            }
            let expected_revision = candidate.revision;
            candidate.revision = candidate
                .revision
                .checked_add(1)
                .ok_or_else(|| ScorchError::Job(format!("scan job {id} revision overflow")))?;
            candidate.updated_at = UtcTimestamp::now();
            if self.store.compare_and_swap(expected_revision, &candidate).await? {
                return Ok(candidate);
            }
        }
        Err(ScorchError::Job(format!(
            "scan job {id} cancellation exceeded {MAX_CAS_ATTEMPTS} revision conflicts"
        )))
    }

    async fn try_recover(&self, id: Uuid) -> Result<Option<ScanJob>> {
        for _ in 0..MAX_CAS_ATTEMPTS {
            let mut candidate = self.get(id).await?;
            if candidate.state.is_terminal()
                || candidate.lease_expires_at.is_some_and(|deadline| deadline > UtcTimestamp::now())
            {
                return Ok(None);
            }
            let expected_revision = candidate.revision;
            transition_job(&mut candidate, ScanJobState::Interrupted, UtcTimestamp::now())?;
            candidate.error = Some("job owner exited before terminal commit".to_string());
            candidate.owner_id = None;
            candidate.lease_expires_at = None;
            candidate.revision = candidate
                .revision
                .checked_add(1)
                .ok_or_else(|| ScorchError::Job(format!("scan job {id} revision overflow")))?;
            candidate.updated_at = UtcTimestamp::now();
            if self.store.compare_and_swap(expected_revision, &candidate).await? {
                return Ok(Some(candidate));
            }
        }
        Err(ScorchError::Job(format!(
            "scan job {id} recovery exceeded {MAX_CAS_ATTEMPTS} revision conflicts"
        )))
    }

    async fn heartbeat(
        &self,
        id: Uuid,
        cancellation: CancellationToken,
        stop: CancellationToken,
    ) -> Result<()> {
        let cancel_on_error = cancellation.clone();
        let result = self.heartbeat_loop(id, cancellation, stop).await;
        if result.is_err() {
            cancel_on_error.cancel();
        }
        result
    }

    async fn heartbeat_loop(
        &self,
        id: Uuid,
        cancellation: CancellationToken,
        stop: CancellationToken,
    ) -> Result<()> {
        let mut interval =
            tokio::time::interval(std::time::Duration::from_millis(HEARTBEAT_MILLISECONDS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut refresh_ticks = 0_u8;
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return Ok(()),
                _ = interval.tick() => {
                    let current = self.get(id).await?;
                    match current.state {
                        ScanJobState::Running | ScanJobState::Cancelling => {
                            if current.state == ScanJobState::Cancelling {
                                cancellation.cancel();
                            }
                            if current.owner_id != Some(self.owner_id) {
                                cancellation.cancel();
                                return Err(ScorchError::Job(format!(
                                    "scan job {id} ownership changed during execution"
                                )));
                            }
                            refresh_ticks = refresh_ticks.saturating_add(1);
                            if refresh_ticks >= LEASE_REFRESH_TICKS {
                                self.mutate(id, |job| {
                                    if matches!(job.state, ScanJobState::Running | ScanJobState::Cancelling)
                                        && job.owner_id == Some(self.owner_id)
                                    {
                                        job.lease_expires_at = Some(lease_deadline());
                                    }
                                    Ok(())
                                })
                                .await?;
                                refresh_ticks = 0;
                            }
                        }
                        ScanJobState::Cancelled
                        | ScanJobState::Succeeded
                        | ScanJobState::Failed
                        | ScanJobState::Interrupted => {
                            cancellation.cancel();
                            return Ok(());
                        }
                        ScanJobState::Queued => {}
                    }
                }
            }
        }
    }

    async fn mutate<F>(&self, id: Uuid, mutation: F) -> Result<ScanJob>
    where
        F: Fn(&mut ScanJob) -> Result<()>,
    {
        for _ in 0..MAX_CAS_ATTEMPTS {
            let mut candidate = self.get(id).await?;
            let expected_revision = candidate.revision;
            mutation(&mut candidate)?;
            candidate.revision = candidate
                .revision
                .checked_add(1)
                .ok_or_else(|| ScorchError::Job(format!("scan job {id} revision overflow")))?;
            candidate.updated_at = UtcTimestamp::now();
            if self.store.compare_and_swap(expected_revision, &candidate).await? {
                return Ok(candidate);
            }
        }
        Err(ScorchError::Job(format!(
            "scan job {id} could not be updated after {MAX_CAS_ATTEMPTS} revision conflicts"
        )))
    }
}

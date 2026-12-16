//! Append-only durable finding-triage persistence and canonical reconstruction.

use std::collections::BTreeSet;

use super::{postgres_record_timestamp, stored_record_time_matches};
use scorchkit_time::UtcTimestamp;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::models::{
    StoredFindingCorrelationDecision, StoredFindingSuppression, StoredFindingTriageTransition,
    TrackedFinding,
};
use crate::engine::error::{Result, ScorchError};
use crate::engine::observation::{CorrelationKey, EvidenceRecord, FindingRecordV2};
use crate::engine::triage::{
    legacy_status_for_triage, material_finding_evidence_identity, FindingCorrelationContributors,
    FindingCorrelationDecision, FindingSuppression, FindingSuppressionScope,
    FindingSuppressionScopeKind, FindingTriage, FindingTriageHistory, FindingTriageState,
    FindingTriageSubject, FindingTriageTransition, TriageActor, TriageActorKind,
    FINDING_CORRELATION_DECISION_SCHEMA_V1, FINDING_SUPPRESSION_SCHEMA_V1,
    FINDING_TRIAGE_SCHEMA_V1, FINDING_TRIAGE_TRANSITION_SCHEMA_V1, MAX_TRIAGE_CORRELATIONS,
    MAX_TRIAGE_REFERENCES, MAX_TRIAGE_SUPPRESSIONS, MAX_TRIAGE_TRANSITIONS,
};

/// Canonical triage state and exact suppression subject attached to a public finding.
pub(crate) struct ValidatedFindingTriage {
    pub(crate) subject: FindingTriageSubject,
    pub(crate) projection: FindingTriage,
}

/// Complete input for one independently authorized triage transition write.
pub struct FindingTransitionWrite {
    pub finding_id: Uuid,
    pub next: FindingTriageState,
    pub actor: TriageActor,
    pub reason: String,
    pub evidence_ids: Vec<String>,
    pub model_analysis_identity: Option<String>,
    pub observed_at: UtcTimestamp,
}

/// Complete input for one independently authorized exact suppression write.
pub struct FindingSuppressionWrite {
    pub finding_id: Uuid,
    pub subject: FindingTriageSubject,
    pub kind: FindingSuppressionScopeKind,
    pub actor: TriageActor,
    pub reason: String,
    pub created_at: UtcTimestamp,
    pub expires_at: Option<UtcTimestamp>,
    pub review_at: Option<UtcTimestamp>,
}

/// Complete input for one independently authorized correlation-decision write.
pub struct FindingCorrelationWrite {
    pub finding_id: Uuid,
    pub contributing_finding_ids: Vec<Uuid>,
    pub evidence_ids: Vec<String>,
    pub facets: Vec<CorrelationKey>,
    pub explanation: String,
    pub actor: TriageActor,
    pub created_at: UtcTimestamp,
}

/// Reconstruct and validate every triage child associated with one canonical finding.
pub(crate) async fn load_validated_triage(
    pool: &PgPool,
    row: &TrackedFinding,
    record: &FindingRecordV2,
) -> Result<ValidatedFindingTriage> {
    let subject = FindingTriageSubject::from_record(row.project_id.to_string(), record);
    subject.validate().map_err(triage_mismatch)?;
    let mut connection = pool
        .acquire()
        .await
        .map_err(|error| ScorchError::Database(format!("acquire triage reader: {error}")))?;
    let history = load_history(&mut connection, row).await?;
    let correlations = load_correlations(&mut connection, row).await?;
    let suppressions = load_matching_suppressions(&mut connection, row, &subject).await?;
    let projection = FindingTriage::new(history, correlations, suppressions);
    projection.validate().map_err(triage_mismatch)?;
    Ok(ValidatedFindingTriage { subject, projection })
}

/// Insert the authoritative first history record for a newly stored finding.
pub(crate) async fn append_initial_transition(
    transaction: &mut Transaction<'_, Postgres>,
    finding_id: Uuid,
    finding_identity: &str,
    observed_at: UtcTimestamp,
) -> Result<()> {
    let transition = FindingTriageTransition::new(
        finding_identity,
        1,
        None,
        FindingTriageState::NeedsContext,
        TriageActor::new(TriageActorKind::System, "finding-ingest/v1"),
        "Initial review required",
        observed_at,
    );
    insert_transition(&mut *transaction, finding_id, &transition).await?;
    Ok(())
}

/// Append a deterministic review transition when rediscovery invalidates an earlier disposition.
pub(crate) async fn reconcile_rediscovery(
    transaction: &mut Transaction<'_, Postgres>,
    row: &TrackedFinding,
    previous: &FindingRecordV2,
    current: &FindingRecordV2,
    observed_at: UtcTimestamp,
) -> Result<bool> {
    let history = load_history(&mut *transaction, row).await?;
    let material_changed =
        material_finding_evidence_identity(previous) != material_finding_evidence_identity(current);
    let (next, reason) = if history.current_state == FindingTriageState::Fixed {
        (FindingTriageState::Regressed, "Fixed finding rediscovered")
    } else if material_changed && history.current_state != FindingTriageState::NeedsContext {
        (FindingTriageState::NeedsContext, "Material finding evidence changed")
    } else {
        return Ok(false);
    };
    let transition = next_transition(
        &history,
        next,
        TriageActor::new(TriageActorKind::System, "finding-ingest/v1"),
        reason,
        current.evidence.iter().map(|evidence| evidence.identity.clone()).collect(),
        None,
        observed_at,
    )?;
    verify_transition_references(&mut *transaction, row.id, &transition).await?;
    insert_transition(&mut *transaction, row.id, &transition).await?;
    update_projection(&mut *transaction, row.id, next, Some(reason)).await?;
    Ok(true)
}

/// Append one independently authorized human transition.
///
/// # Errors
///
/// Returns an error for missing/corrupt durable state, an invalid transition, a foreign
/// reference, or a transaction failure.
pub async fn transition_finding(pool: &PgPool, write: FindingTransitionWrite) -> Result<bool> {
    let mut transaction = begin(pool, "finding triage transition").await?;
    let row = lock_finding(&mut transaction, write.finding_id).await?;
    let history = load_history(&mut transaction, &row).await?;
    if history.current_state == write.next {
        transaction.rollback().await.map_err(|error| {
            ScorchError::Database(format!("rollback idempotent triage transition: {error}"))
        })?;
        return Ok(false);
    }
    let transition = next_transition(
        &history,
        write.next,
        write.actor,
        &write.reason,
        write.evidence_ids,
        write.model_analysis_identity,
        write.observed_at,
    )?;
    verify_transition_references(&mut transaction, write.finding_id, &transition).await?;
    insert_transition(&mut transaction, write.finding_id, &transition).await?;
    update_projection(&mut transaction, write.finding_id, write.next, Some(&transition.reason))
        .await?;
    commit(transaction, "finding triage transition").await?;
    Ok(true)
}

/// Append one exact, time-bounded suppression derived from a canonical finding subject.
///
/// # Errors
///
/// Returns an error for missing/corrupt durable state, invalid scope/lifetime, an identity
/// conflict, or a transaction failure.
pub async fn create_suppression(pool: &PgPool, write: FindingSuppressionWrite) -> Result<bool> {
    write.subject.validate().map_err(triage_request)?;
    let project_id = Uuid::parse_str(&write.subject.project_identity)
        .map_err(|_| triage_request("suppression project identity is not a UUID"))?;
    let mut transaction = begin(pool, "finding suppression").await?;
    lock_project(&mut transaction, project_id).await?;
    let row = lock_finding(&mut transaction, write.finding_id).await?;
    if row.stable_identity != write.subject.finding_identity || row.project_id != project_id {
        return Err(triage_mismatch("suppression finding identity changed before write"));
    }
    let suppression = FindingSuppression::new(
        FindingSuppressionScope::for_subject(write.kind, &write.subject),
        write.actor,
        write.reason,
        write.created_at,
        write.expires_at,
        write.review_at,
    );
    suppression.validate().map_err(triage_request)?;
    let raw = serde_json::to_value(&suppression)
        .map_err(|error| triage_mismatch(format!("serialize suppression: {error}")))?;
    let result = sqlx::query(
        "INSERT INTO finding_suppressions \
         (project_id, origin_finding_id, suppression_identity, suppression_schema, scope_kind, \
          finding_identity, rule_identity, target_identity, actor_kind, actor_identity, \
          raw_suppression, created_at, expires_at, review_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
         ON CONFLICT (project_id, suppression_identity) DO NOTHING",
    )
    .bind(row.project_id)
    .bind(row.id)
    .bind(&suppression.identity)
    .bind(&suppression.schema)
    .bind(scope_kind(suppression.scope.kind))
    .bind(&suppression.scope.finding_identity)
    .bind(&suppression.scope.rule_identity)
    .bind(&suppression.scope.target_identity)
    .bind(actor_kind(suppression.actor.kind))
    .bind(&suppression.actor.identity)
    .bind(raw)
    .bind(postgres_record_timestamp(suppression.created_at)?)
    .bind(suppression.expires_at.map(postgres_record_timestamp).transpose()?)
    .bind(suppression.review_at.map(postgres_record_timestamp).transpose()?)
    .execute(&mut *transaction)
    .await
    .map_err(|error| ScorchError::Database(format!("insert finding suppression: {error}")))?;
    let changed = result.rows_affected() == 1;
    if !changed {
        validate_existing_suppression(&mut transaction, row.project_id, &suppression).await?;
    }
    ensure_suppression_bound(&mut transaction, row.project_id).await?;
    commit(transaction, "finding suppression").await?;
    Ok(changed)
}

/// Append one canonical correlation decision after proving every contributor and evidence owner.
///
/// # Errors
///
/// Returns an error for missing/corrupt durable state, foreign contributors/evidence, malformed
/// canonical content, an identity conflict, or a transaction failure.
pub async fn record_correlation(pool: &PgPool, write: FindingCorrelationWrite) -> Result<bool> {
    let unique_ids: BTreeSet<_> = write.contributing_finding_ids.iter().copied().collect();
    if unique_ids.len() != write.contributing_finding_ids.len()
        || unique_ids.len() > MAX_TRIAGE_REFERENCES
        || !unique_ids.contains(&write.finding_id)
    {
        return Err(triage_request(
            "correlation contributor IDs must be unique, bounded, and include the parent finding",
        ));
    }
    let mut transaction = begin(pool, "finding correlation").await?;
    lock_correlation_findings(&mut transaction, &unique_ids).await?;
    let row = lock_finding(&mut transaction, write.finding_id).await?;
    let contributors = correlation_contributors(
        &mut transaction,
        &row,
        &write.contributing_finding_ids,
        write.evidence_ids,
        write.facets,
    )
    .await?;
    let decision = FindingCorrelationDecision::new(
        &row.stable_identity,
        contributors,
        write.explanation,
        write.actor,
        write.created_at,
    );
    decision.validate().map_err(triage_request)?;
    let raw = serde_json::to_value(&decision)
        .map_err(|error| triage_mismatch(format!("serialize correlation decision: {error}")))?;
    let result = sqlx::query(
        "INSERT INTO finding_correlation_decisions \
         (tracked_finding_id, decision_identity, decision_schema, actor_kind, actor_identity, \
          raw_decision, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (tracked_finding_id, decision_identity) DO NOTHING",
    )
    .bind(row.id)
    .bind(&decision.identity)
    .bind(&decision.schema)
    .bind(actor_kind(decision.actor.kind))
    .bind(&decision.actor.identity)
    .bind(raw)
    .bind(postgres_record_timestamp(decision.created_at)?)
    .execute(&mut *transaction)
    .await
    .map_err(|error| ScorchError::Database(format!("insert finding correlation: {error}")))?;
    let changed = result.rows_affected() == 1;
    if !changed {
        validate_existing_correlation(&mut transaction, row.id, &decision).await?;
    }
    ensure_correlation_bound(&mut transaction, row.id).await?;
    commit(transaction, "finding correlation").await?;
    Ok(changed)
}

async fn load_history(
    connection: &mut PgConnection,
    row: &TrackedFinding,
) -> Result<FindingTriageHistory> {
    let query_limit = bounded_query_limit(MAX_TRIAGE_TRANSITIONS)?;
    let rows = sqlx::query_as::<_, StoredFindingTriageTransition>(
        "SELECT * FROM finding_triage_transitions WHERE tracked_finding_id = $1 \
         ORDER BY sequence LIMIT $2",
    )
    .bind(row.id)
    .bind(query_limit)
    .fetch_all(&mut *connection)
    .await
    .map_err(|error| ScorchError::Database(format!("load finding triage history: {error}")))?;
    if rows.len() > MAX_TRIAGE_TRANSITIONS {
        return Err(triage_mismatch("transition history exceeds its public bound"));
    }
    let transitions = rows
        .iter()
        .map(|stored| validate_transition_row(row, stored))
        .collect::<Result<Vec<_>>>()?;
    let current_state = transitions
        .last()
        .map(|transition| transition.to)
        .ok_or_else(|| triage_mismatch("finding has no canonical initial transition"))?;
    let history = FindingTriageHistory {
        schema: FINDING_TRIAGE_SCHEMA_V1.to_string(),
        finding_identity: row.stable_identity.clone(),
        current_state,
        transitions,
    };
    history.validate().map_err(triage_mismatch)?;
    if row.triage_state != current_state.as_str()
        || row.status != legacy_status_for_triage(current_state)
    {
        return Err(triage_mismatch(
            "finding current-state projection differs from authoritative history",
        ));
    }
    Ok(history)
}

async fn load_correlations(
    connection: &mut PgConnection,
    row: &TrackedFinding,
) -> Result<Vec<FindingCorrelationDecision>> {
    let query_limit = bounded_query_limit(MAX_TRIAGE_CORRELATIONS)?;
    let rows = sqlx::query_as::<_, StoredFindingCorrelationDecision>(
        "SELECT * FROM finding_correlation_decisions WHERE tracked_finding_id = $1 \
         ORDER BY created_at, decision_identity LIMIT $2",
    )
    .bind(row.id)
    .bind(query_limit)
    .fetch_all(&mut *connection)
    .await
    .map_err(|error| ScorchError::Database(format!("load finding correlations: {error}")))?;
    if rows.len() > MAX_TRIAGE_CORRELATIONS {
        return Err(triage_mismatch("correlation history exceeds its public bound"));
    }
    let mut correlations = Vec::with_capacity(rows.len());
    for stored in &rows {
        let decision = validate_correlation_row(row, stored)?;
        validate_correlation_ownership(connection, row.project_id, &decision).await?;
        correlations.push(decision);
    }
    Ok(correlations)
}

async fn load_matching_suppressions(
    connection: &mut PgConnection,
    row: &TrackedFinding,
    subject: &FindingTriageSubject,
) -> Result<Vec<FindingSuppression>> {
    let query_limit = bounded_query_limit(MAX_TRIAGE_SUPPRESSIONS)?;
    let rows = sqlx::query_as::<_, StoredFindingSuppression>(
        "SELECT * FROM finding_suppressions WHERE project_id = $1 \
         ORDER BY created_at, suppression_identity LIMIT $2",
    )
    .bind(row.project_id)
    .bind(query_limit)
    .fetch_all(&mut *connection)
    .await
    .map_err(|error| ScorchError::Database(format!("load finding suppressions: {error}")))?;
    if rows.len() > MAX_TRIAGE_SUPPRESSIONS {
        return Err(triage_mismatch("project suppression history exceeds its public bound"));
    }
    validate_suppression_origins(connection, row.project_id, &rows).await?;
    rows.iter()
        .map(|stored| validate_suppression_row(row.project_id, stored))
        .filter_map(|suppression| match suppression {
            Ok(suppression) if suppression.scope.matches(subject) => Some(Ok(suppression)),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect()
}

fn validate_transition_row(
    parent: &TrackedFinding,
    row: &StoredFindingTriageTransition,
) -> Result<FindingTriageTransition> {
    let transition: FindingTriageTransition = serde_json::from_value(row.raw_transition.clone())
        .map_err(|error| triage_mismatch(format!("invalid raw triage transition: {error}")))?;
    transition.validate().map_err(triage_mismatch)?;
    if row.tracked_finding_id != parent.id
        || row.transition_identity != transition.identity
        || row.transition_schema != FINDING_TRIAGE_TRANSITION_SCHEMA_V1
        || row.sequence != i32::try_from(transition.sequence).unwrap_or(i32::MIN)
        || row.from_state.as_deref() != transition.from.map(FindingTriageState::as_str)
        || row.to_state != transition.to.as_str()
        || row.actor_kind != actor_kind(transition.actor.kind)
        || row.actor_identity != transition.actor.identity
        || !stored_record_time_matches(row.observed_at, transition.observed_at)
        || transition.finding_identity != parent.stable_identity
        || row.raw_transition
            != serde_json::to_value(&transition)
                .map_err(|error| triage_mismatch(format!("serialize triage transition: {error}")))?
    {
        return Err(triage_mismatch(
            "triage transition canonical document and duplicated projection differ",
        ));
    }
    Ok(transition)
}

fn validate_correlation_row(
    parent: &TrackedFinding,
    row: &StoredFindingCorrelationDecision,
) -> Result<FindingCorrelationDecision> {
    let decision: FindingCorrelationDecision = serde_json::from_value(row.raw_decision.clone())
        .map_err(|error| triage_mismatch(format!("invalid raw correlation decision: {error}")))?;
    decision.validate().map_err(triage_mismatch)?;
    if row.tracked_finding_id != parent.id
        || row.decision_identity != decision.identity
        || row.decision_schema != FINDING_CORRELATION_DECISION_SCHEMA_V1
        || row.actor_kind != actor_kind(decision.actor.kind)
        || row.actor_identity != decision.actor.identity
        || !stored_record_time_matches(row.created_at, decision.created_at)
        || decision.finding_identity != parent.stable_identity
        || row.raw_decision
            != serde_json::to_value(&decision).map_err(|error| {
                triage_mismatch(format!("serialize correlation decision: {error}"))
            })?
    {
        return Err(triage_mismatch(
            "correlation decision canonical document and duplicated projection differ",
        ));
    }
    Ok(decision)
}

fn validate_suppression_row(
    project_id: Uuid,
    row: &StoredFindingSuppression,
) -> Result<FindingSuppression> {
    let suppression: FindingSuppression = serde_json::from_value(row.raw_suppression.clone())
        .map_err(|error| triage_mismatch(format!("invalid raw finding suppression: {error}")))?;
    suppression.validate().map_err(triage_mismatch)?;
    if row.project_id != project_id
        || row.suppression_identity != suppression.identity
        || row.suppression_schema != FINDING_SUPPRESSION_SCHEMA_V1
        || row.scope_kind != scope_kind(suppression.scope.kind)
        || row.finding_identity != suppression.scope.finding_identity
        || row.rule_identity != suppression.scope.rule_identity
        || row.target_identity != suppression.scope.target_identity
        || row.actor_kind != actor_kind(suppression.actor.kind)
        || row.actor_identity != suppression.actor.identity
        || !stored_record_time_matches(row.created_at, suppression.created_at)
        || !optional_time_matches(row.expires_at, suppression.expires_at)
        || !optional_time_matches(row.review_at, suppression.review_at)
        || suppression.scope.project_identity != project_id.to_string()
        || row.raw_suppression
            != serde_json::to_value(&suppression).map_err(|error| {
                triage_mismatch(format!("serialize finding suppression: {error}"))
            })?
    {
        return Err(triage_mismatch(
            "finding suppression canonical document and duplicated projection differ",
        ));
    }
    Ok(suppression)
}

async fn validate_correlation_ownership(
    connection: &mut PgConnection,
    project_id: Uuid,
    decision: &FindingCorrelationDecision,
) -> Result<()> {
    let findings = sqlx::query_as::<_, (String, serde_json::Value)>(
        "SELECT stable_identity, raw_finding FROM tracked_findings \
         WHERE project_id = $1 AND stable_identity = ANY($2)",
    )
    .bind(project_id)
    .bind(&decision.contributing_finding_identities)
    .fetch_all(&mut *connection)
    .await
    .map_err(|error| ScorchError::Database(format!("validate correlation findings: {error}")))?;
    let found_identities: BTreeSet<_> =
        findings.iter().map(|(identity, _)| identity.clone()).collect();
    let expected_identities: BTreeSet<_> =
        decision.contributing_finding_identities.iter().cloned().collect();
    if found_identities != expected_identities {
        return Err(triage_mismatch("correlation contributor is outside the finding project"));
    }
    let evidence = sqlx::query_as::<_, (String, serde_json::Value)>(
        "SELECT finding.stable_identity, evidence.raw_evidence \
         FROM finding_evidence AS evidence \
         INNER JOIN tracked_findings AS finding ON finding.id = evidence.tracked_finding_id \
         WHERE finding.project_id = $1 AND evidence.evidence_identity = ANY($2) \
           AND finding.stable_identity = ANY($3)",
    )
    .bind(project_id)
    .bind(&decision.evidence_ids)
    .bind(&decision.contributing_finding_identities)
    .fetch_all(&mut *connection)
    .await
    .map_err(|error| ScorchError::Database(format!("validate correlation evidence: {error}")))?;
    let mut evidence_identities = BTreeSet::new();
    let declared_scanners: BTreeSet<_> = decision.scanner_ids.iter().cloned().collect();
    for (identity, raw) in evidence {
        if !expected_identities.contains(&identity) {
            return Err(triage_mismatch("correlation evidence belongs to another finding"));
        }
        let record: EvidenceRecord = serde_json::from_value(raw)
            .map_err(|error| triage_mismatch(format!("invalid correlation evidence: {error}")))?;
        let record = record.normalized();
        evidence_identities.insert(record.identity);
        if !declared_scanners.contains(&record.provenance.scanner_id) {
            return Err(triage_mismatch(
                "correlation evidence scanner is absent from the decision inventory",
            ));
        }
    }
    let expected_evidence: BTreeSet<_> = decision.evidence_ids.iter().cloned().collect();
    if evidence_identities != expected_evidence {
        return Err(triage_mismatch("correlation evidence identity or ownership differs"));
    }
    for (_, raw) in findings {
        let _: crate::engine::finding::Finding = serde_json::from_value(raw)
            .map_err(|error| triage_mismatch(format!("invalid correlation finding: {error}")))?;
    }
    Ok(())
}

async fn correlation_contributors(
    transaction: &mut Transaction<'_, Postgres>,
    parent: &TrackedFinding,
    finding_ids: &[Uuid],
    evidence_ids: Vec<String>,
    facets: Vec<CorrelationKey>,
) -> Result<FindingCorrelationContributors> {
    let unique_ids: BTreeSet<_> = finding_ids.iter().copied().collect();
    if unique_ids.len() != finding_ids.len() || !unique_ids.contains(&parent.id) {
        return Err(triage_request(
            "correlation contributor IDs must be unique and include the parent finding",
        ));
    }
    let ids: Vec<_> = unique_ids.into_iter().collect();
    let rows = sqlx::query_as::<_, (Uuid, String, serde_json::Value)>(
        "SELECT id, stable_identity, raw_finding FROM tracked_findings \
         WHERE project_id = $1 AND id = ANY($2) ORDER BY id FOR UPDATE",
    )
    .bind(parent.project_id)
    .bind(&ids)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|error| ScorchError::Database(format!("lock correlation findings: {error}")))?;
    if rows.len() != ids.len() {
        return Err(triage_request("correlation contributor is outside the finding project"));
    }
    let finding_identities: Vec<_> = rows.iter().map(|(_, identity, _)| identity.clone()).collect();
    let allowed: BTreeSet<_> = rows.iter().map(|(id, _, _)| *id).collect();
    let mut scanner_ids = BTreeSet::new();
    for (_, _, raw) in &rows {
        let finding: crate::engine::finding::Finding = serde_json::from_value(raw.clone())
            .map_err(|error| triage_mismatch(format!("invalid correlation finding: {error}")))?;
        scanner_ids.insert(finding.canonical_appsec().provenance.scanner_id);
    }
    let evidence_rows = sqlx::query_as::<_, (Uuid, String, serde_json::Value)>(
        "SELECT tracked_finding_id, evidence_identity, raw_evidence FROM finding_evidence \
         WHERE tracked_finding_id = ANY($1) AND evidence_identity = ANY($2)",
    )
    .bind(&ids)
    .bind(&evidence_ids)
    .fetch_all(&mut **transaction)
    .await
    .map_err(|error| ScorchError::Database(format!("load correlation evidence: {error}")))?;
    let mut found_evidence = BTreeSet::new();
    for (owner, identity, raw) in evidence_rows {
        if !allowed.contains(&owner) {
            return Err(triage_mismatch("correlation evidence belongs to another finding"));
        }
        let evidence: EvidenceRecord = serde_json::from_value(raw)
            .map_err(|error| triage_mismatch(format!("invalid correlation evidence: {error}")))?;
        let evidence = evidence.normalized();
        if evidence.identity != identity {
            return Err(triage_mismatch("correlation evidence projection differs"));
        }
        found_evidence.insert(identity);
        scanner_ids.insert(evidence.provenance.scanner_id);
    }
    let expected_evidence: BTreeSet<_> = evidence_ids.iter().cloned().collect();
    if found_evidence != expected_evidence {
        return Err(triage_request("correlation evidence is missing or outside contributors"));
    }
    Ok(FindingCorrelationContributors {
        finding_identities,
        scanner_ids: scanner_ids.into_iter().collect(),
        evidence_ids,
        facets,
    })
}

fn next_transition(
    history: &FindingTriageHistory,
    next: FindingTriageState,
    actor: TriageActor,
    reason: &str,
    evidence_ids: Vec<String>,
    model_analysis_identity: Option<String>,
    observed_at: UtcTimestamp,
) -> Result<FindingTriageTransition> {
    if history.transitions.len() >= MAX_TRIAGE_TRANSITIONS {
        return Err(triage_limit("finding triage transition history exceeds its bound"));
    }
    let sequence = u32::try_from(history.transitions.len())
        .map_err(|_| triage_mismatch("transition sequence exceeds u32"))?
        .checked_add(1)
        .ok_or_else(|| triage_mismatch("transition sequence overflow"))?;
    let transition = FindingTriageTransition::new(
        &history.finding_identity,
        sequence,
        Some(history.current_state),
        next,
        actor,
        reason,
        observed_at,
    )
    .with_references(evidence_ids, model_analysis_identity);
    transition.validate().map_err(triage_request)?;
    Ok(transition)
}

async fn verify_transition_references(
    connection: &mut PgConnection,
    finding_id: Uuid,
    transition: &FindingTriageTransition,
) -> Result<()> {
    let evidence_count: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT evidence_identity) FROM finding_evidence \
         WHERE tracked_finding_id = $1 AND evidence_identity = ANY($2)",
    )
    .bind(finding_id)
    .bind(&transition.evidence_ids)
    .fetch_one(&mut *connection)
    .await
    .map_err(|error| ScorchError::Database(format!("verify triage evidence: {error}")))?;
    if usize::try_from(evidence_count).ok() != Some(transition.evidence_ids.len()) {
        return Err(triage_request("triage evidence does not belong to the finding"));
    }
    if let Some(identity) = &transition.model_analysis_identity {
        let found: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM finding_agent_analysis \
             WHERE tracked_finding_id = $1 AND analysis_identity = $2)",
        )
        .bind(finding_id)
        .bind(identity)
        .fetch_one(&mut *connection)
        .await
        .map_err(|error| ScorchError::Database(format!("verify triage model analysis: {error}")))?;
        if !found {
            return Err(triage_request("triage model analysis does not belong to the finding"));
        }
    }
    Ok(())
}

async fn insert_transition(
    connection: &mut PgConnection,
    finding_id: Uuid,
    transition: &FindingTriageTransition,
) -> Result<()> {
    transition.validate().map_err(triage_mismatch)?;
    let raw = serde_json::to_value(transition)
        .map_err(|error| triage_mismatch(format!("serialize triage transition: {error}")))?;
    sqlx::query(
        "INSERT INTO finding_triage_transitions \
         (tracked_finding_id, transition_identity, transition_schema, sequence, from_state, \
          to_state, actor_kind, actor_identity, raw_transition, observed_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(finding_id)
    .bind(&transition.identity)
    .bind(&transition.schema)
    .bind(i32::try_from(transition.sequence).map_err(|_| {
        triage_mismatch("triage transition sequence exceeds durable representation")
    })?)
    .bind(transition.from.map(FindingTriageState::as_str))
    .bind(transition.to.as_str())
    .bind(actor_kind(transition.actor.kind))
    .bind(&transition.actor.identity)
    .bind(raw)
    .bind(postgres_record_timestamp(transition.observed_at)?)
    .execute(&mut *connection)
    .await
    .map_err(|error| ScorchError::Database(format!("insert finding triage transition: {error}")))?;
    Ok(())
}

async fn update_projection(
    connection: &mut PgConnection,
    finding_id: Uuid,
    state: FindingTriageState,
    note: Option<&str>,
) -> Result<()> {
    let result = sqlx::query(
        "UPDATE tracked_findings SET triage_state = $2, status = $3, status_note = $4 \
         WHERE id = $1",
    )
    .bind(finding_id)
    .bind(state.as_str())
    .bind(legacy_status_for_triage(state))
    .bind(note)
    .execute(&mut *connection)
    .await
    .map_err(|error| ScorchError::Database(format!("update finding triage projection: {error}")))?;
    if result.rows_affected() != 1 {
        return Err(triage_mismatch("triage parent disappeared during transition"));
    }
    Ok(())
}

async fn lock_finding(
    transaction: &mut Transaction<'_, Postgres>,
    finding_id: Uuid,
) -> Result<TrackedFinding> {
    sqlx::query_as::<_, TrackedFinding>("SELECT * FROM tracked_findings WHERE id = $1 FOR UPDATE")
        .bind(finding_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|error| ScorchError::Database(format!("lock triage finding: {error}")))?
        .ok_or_else(|| ScorchError::Config(format!("finding '{finding_id}' was not found")))
}

async fn lock_project(transaction: &mut Transaction<'_, Postgres>, project_id: Uuid) -> Result<()> {
    let found = sqlx::query_scalar::<_, Uuid>("SELECT id FROM projects WHERE id = $1 FOR UPDATE")
        .bind(project_id)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|error| ScorchError::Database(format!("lock suppression project: {error}")))?;
    if found.is_none() {
        return Err(ScorchError::Config(format!("project '{project_id}' was not found")));
    }
    Ok(())
}

async fn lock_correlation_findings(
    transaction: &mut Transaction<'_, Postgres>,
    finding_ids: &BTreeSet<Uuid>,
) -> Result<()> {
    for finding_id in finding_ids {
        let key = format!("finding-correlation/v1:{finding_id}");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(key)
            .execute(&mut **transaction)
            .await
            .map_err(|error| {
                ScorchError::Database(format!("lock correlation finding identity: {error}"))
            })?;
    }
    Ok(())
}

async fn ensure_correlation_bound(
    transaction: &mut Transaction<'_, Postgres>,
    finding_id: Uuid,
) -> Result<()> {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM finding_correlation_decisions WHERE tracked_finding_id = $1",
    )
    .bind(finding_id)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|error| ScorchError::Database(format!("count finding correlations: {error}")))?;
    ensure_count_bound(count, MAX_TRIAGE_CORRELATIONS, "finding correlation history")
}

async fn ensure_suppression_bound(
    transaction: &mut Transaction<'_, Postgres>,
    project_id: Uuid,
) -> Result<()> {
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM finding_suppressions WHERE project_id = $1")
            .bind(project_id)
            .fetch_one(&mut **transaction)
            .await
            .map_err(|error| {
                ScorchError::Database(format!("count finding suppressions: {error}"))
            })?;
    ensure_count_bound(count, MAX_TRIAGE_SUPPRESSIONS, "project suppression history")
}

fn ensure_count_bound(count: i64, maximum: usize, label: &str) -> Result<()> {
    let count = usize::try_from(count)
        .map_err(|_| triage_mismatch(format!("{label} count is negative or too large")))?;
    if count > maximum {
        return Err(triage_limit(format!("{label} exceeds its bound")));
    }
    Ok(())
}

async fn validate_suppression_origins(
    connection: &mut PgConnection,
    project_id: Uuid,
    rows: &[StoredFindingSuppression],
) -> Result<()> {
    let expected: BTreeSet<_> = rows.iter().map(|row| row.origin_finding_id).collect();
    let origin_ids: Vec<_> = expected.iter().copied().collect();
    let actual: BTreeSet<_> = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM tracked_findings WHERE project_id = $1 AND id = ANY($2)",
    )
    .bind(project_id)
    .bind(&origin_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(|error| ScorchError::Database(format!("validate suppression origins: {error}")))?
    .into_iter()
    .collect();
    if actual != expected {
        return Err(triage_mismatch("finding suppression origin is outside its declared project"));
    }
    Ok(())
}

async fn validate_existing_suppression(
    transaction: &mut Transaction<'_, Postgres>,
    project_id: Uuid,
    expected: &FindingSuppression,
) -> Result<()> {
    let row = sqlx::query_as::<_, StoredFindingSuppression>(
        "SELECT * FROM finding_suppressions WHERE project_id = $1 AND suppression_identity = $2",
    )
    .bind(project_id)
    .bind(&expected.identity)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|error| ScorchError::Database(format!("read existing suppression: {error}")))?;
    let declared: FindingSuppression = serde_json::from_value(row.raw_suppression.clone())
        .map_err(|error| triage_mismatch(format!("invalid existing suppression: {error}")))?;
    if declared != *expected {
        return Err(triage_mismatch("suppression identity conflicts with different content"));
    }
    if row.project_id != project_id
        || row.suppression_identity != expected.identity
        || row.suppression_schema != expected.schema
        || row.scope_kind != scope_kind(expected.scope.kind)
        || row.finding_identity != expected.scope.finding_identity
        || row.rule_identity != expected.scope.rule_identity
        || row.target_identity != expected.scope.target_identity
        || row.actor_kind != actor_kind(expected.actor.kind)
        || row.actor_identity != expected.actor.identity
        || !stored_record_time_matches(row.created_at, expected.created_at)
        || !optional_time_matches(row.expires_at, expected.expires_at)
        || !optional_time_matches(row.review_at, expected.review_at)
        || row.raw_suppression != serde_json::to_value(expected).map_err(triage_mismatch)?
    {
        return Err(triage_mismatch("existing suppression projection differs"));
    }
    Ok(())
}

async fn validate_existing_correlation(
    transaction: &mut Transaction<'_, Postgres>,
    finding_id: Uuid,
    expected: &FindingCorrelationDecision,
) -> Result<()> {
    let row = sqlx::query_as::<_, StoredFindingCorrelationDecision>(
        "SELECT * FROM finding_correlation_decisions WHERE tracked_finding_id = $1 AND decision_identity = $2",
    )
    .bind(finding_id)
    .bind(&expected.identity)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|error| ScorchError::Database(format!("read existing correlation: {error}")))?;
    let declared: C = serde_json::from_value(row.raw_decision.clone()).map_err(triage_mismatch)?;
    if declared != *expected
        || row.tracked_finding_id != finding_id
        || row.decision_identity != expected.identity
        || row.decision_schema != expected.schema
        || row.actor_kind != actor_kind(expected.actor.kind)
        || row.actor_identity != expected.actor.identity
        || !stored_record_time_matches(row.created_at, expected.created_at)
        || row.raw_decision != serde_json::to_value(expected).map_err(triage_mismatch)?
    {
        return Err(triage_mismatch("existing correlation projection differs"));
    }
    Ok(())
}

type C = FindingCorrelationDecision;

async fn begin<'a>(pool: &'a PgPool, label: &str) -> Result<Transaction<'a, Postgres>> {
    pool.begin().await.map_err(|error| ScorchError::Database(format!("begin {label}: {error}")))
}

async fn commit(transaction: Transaction<'_, Postgres>, label: &str) -> Result<()> {
    transaction
        .commit()
        .await
        .map_err(|error| ScorchError::Database(format!("commit {label}: {error}")))
}

fn bounded_query_limit(maximum: usize) -> Result<i64> {
    i64::try_from(maximum.saturating_add(1))
        .map_err(|_| triage_mismatch("triage query limit overflow"))
}

const fn actor_kind(kind: TriageActorKind) -> &'static str {
    match kind {
        TriageActorKind::Human => "human",
        TriageActorKind::System => "system",
    }
}

const fn scope_kind(kind: FindingSuppressionScopeKind) -> &'static str {
    match kind {
        FindingSuppressionScopeKind::Finding => "finding",
        FindingSuppressionScopeKind::Rule => "rule",
        FindingSuppressionScopeKind::Target => "target",
        FindingSuppressionScopeKind::RuleTarget => "rule_target",
    }
}

fn optional_time_matches(column: Option<UtcTimestamp>, recorded: Option<UtcTimestamp>) -> bool {
    match (column, recorded) {
        (Some(column), Some(recorded)) => stored_record_time_matches(column, recorded),
        (None, None) => true,
        _ => false,
    }
}

fn triage_mismatch(error: impl std::fmt::Display) -> ScorchError {
    ScorchError::Database(format!("canonical triage projection mismatch: {error}"))
}

fn triage_request(error: impl std::fmt::Display) -> ScorchError {
    ScorchError::Config(format!("invalid finding triage request: {error}"))
}

fn triage_limit(error: impl std::fmt::Display) -> ScorchError {
    ScorchError::Database(error.to_string())
}

//! Authenticated local review decisions. The service owns the decision even without a host hook.
use super::{footprint, hex, ledger, worker, Client, Record, Result};
use postgres::Transaction;
use scorchkit_core::{canonical_json_sha256, sha256_hex};
use serde::Deserialize;
use serde_json::{json, Value};

mod brief;
mod followup;
mod panel;
mod policy;
mod report;
use policy::{Grant, Guard, Role};
type Rule<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Authority {
    project: String,
    review: String,
    plan: String,
    assignment: String,
    key: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Start { principal: String },
    Show,
    Report(Box<report::Query>),
    Sources { other: Option<Authority> },
    Brief(brief::Query),
    Exception { entry: followup::Proposal },
    ReviewerStatus { entry: brief::Reviewer },
    Audit,
    Panel { documents: ledger::examine::controls::Documents, event: panel::Step },
    Delegate { grant: Grant },
    Revoke { target: String },
    Reassign { target: String, principal: String },
    Pause,
    Resume,
    Notice { host: String, event: String, turn: String },
    Examine { selected: ledger::examine::Selection },
    Worker { operation: Box<worker::Operation> },
    Submit { question: String, worker: String, citation: String },
    Attest { digest: String },
    Close,
    EndWithGaps,
}

pub(super) fn exists(tx: &mut Transaction<'_>, review: &str) -> Result<bool> {
    Ok(tx.query_opt("SELECT 1 FROM review.managed WHERE review_id=$1", &[&review])?.is_some())
}

fn load(tx: &mut Transaction<'_>, id: &str) -> Result<Guard> {
    let row =
        tx.query_one("SELECT data,checksum FROM review.managed WHERE review_id=$1", &[&id])?;
    let data: Value = row.try_get(0)?;
    if canonical_json_sha256(&data) != row.try_get::<_, String>(1)? {
        return Err("invalid assignment history".into());
    }
    let guard: Guard = serde_json::from_value(data)?;
    if guard.review != id {
        return Err("invalid assignment scope".into());
    }
    Ok(guard)
}

fn save(tx: &mut Transaction<'_>, guard: &Guard) -> Result<()> {
    let data = serde_json::to_value(guard)?;
    let checksum = canonical_json_sha256(&data);
    tx.execute(
        "INSERT INTO review.managed VALUES ($1,$2,$3)
        ON CONFLICT(review_id) DO UPDATE SET data=EXCLUDED.data,checksum=EXCLUDED.checksum",
        &[&guard.review, &data, &checksum],
    )?;
    Ok(())
}

struct Request<'a> {
    project: &'a str,
    rows: &'a [Record],
    id: &'a str,
    auth: Option<Authority>,
    now: i64,
    action: &'static str,
    observation: Option<Value>,
    actor: Option<String>,
    parent: Option<String>,
    revision: Option<String>,
    review: Option<String>,
}

fn journal(tx: &mut Transaction<'_>, ctx: &Request<'_>, result: &mut Value) -> Result<()> {
    let id = ctx.review.as_deref().unwrap_or("unbound");
    let event = json!({"project":ctx.project,"review":ctx.review,"time":ctx.now,"assignment":ctx.actor,
        "parent":ctx.parent,"revision":ctx.revision,"request":hex(ctx.id,32).then_some(ctx.id),
        "operation":ctx.action,"observation":ctx.observation,"decision":result["decision"],"reason":result["reason"],
        "replay":result["replay"],"plan":ctx.auth.as_ref().filter(|_|ctx.actor.is_some()).map(|a|&a.plan)});
    let digest = canonical_json_sha256(&event);
    let count: i64 = tx
        .query_one("SELECT COUNT(*) FROM review.decisions WHERE review_id=$1", &[&id])?
        .try_get(0)?;
    // Keep capacity for at most 512 accepted edits and 32 pairs of worker decisions.
    // Once routine access fills its share, surface read/rejection events to the service log.
    if count >= 3072
        && (matches!(ctx.action, "report" | "show" | "brief" | "audit" | "sources")
            || result["decision"] == "denied"
            || result["replay"] == true)
    {
        result["audit_log"] = event;
        return Ok(());
    }
    if count >= 4096 {
        return Err("decision history full".into());
    }
    tx.execute(
        "INSERT INTO review.decisions(review_id,event,checksum) VALUES ($1,$2,$3)",
        &[&id, &event, &digest],
    )?;
    Ok(())
}

fn audit(tx: &mut Transaction<'_>, review: &str) -> Result<Value> {
    let mut events = vec![];
    for row in tx.query("SELECT event,checksum FROM review.decisions WHERE review_id=$1 ORDER BY ordinal DESC LIMIT 128",&[&review])?{
        let data:Value=row.try_get(0)?;
        if canonical_json_sha256(&data)!=row.try_get::<_,String>(1)?||data["review"]!=review{
            return Err("invalid decision record".into());
        }
        events.push(data);
    }
    Ok(json!({"events":events}))
}

fn action_name(value: &Value) -> &'static str {
    if value["kind"] == "worker" {
        match value["operation"]["kind"].as_str() {
            Some("begin") => return "worker_begin",
            Some("finish") => return "worker_finish",
            _ => return "invalid",
        }
    }
    const NAMES: [&str; 21] = [
        "report",
        "exception",
        "panel",
        "start",
        "show",
        "audit",
        "sources",
        "brief",
        "examine",
        "reviewer_status",
        "delegate",
        "revoke",
        "reassign",
        "pause",
        "resume",
        "notice",
        "worker",
        "submit",
        "attest",
        "close",
        "end_with_gaps",
    ];
    NAMES.into_iter().find(|name| value["kind"] == *name).unwrap_or("invalid")
}

fn apply_worker(
    tx: &mut Transaction<'_>,
    ctx: &Request<'_>,
    guard: &mut Guard,
    actor: &str,
    op: worker::Operation,
) -> Rule<Value> {
    let grant = &guard.seats[actor];
    if !grant.check {
        return Err("operation_denied");
    }
    let begin = match &op {
        worker::Operation::Begin { work: Some(work), request, .. } => {
            if request != ctx.id
                || work.assignment.as_deref() != Some(actor)
                || work.review != guard.review
                || grant.question.as_ref().is_some_and(|q| q != &work.question)
            {
                return Err("outside_assignment");
            }
            true
        }
        worker::Operation::Finish { request, .. } if request == ctx.id => false,
        _ => return Err("operation_denied"),
    };
    let answer =
        worker::process(tx, ctx.project, ctx.rows, op, ctx.now, Some((actor, &guard.review)))
            .map_err(|_| "invalid_step")?;
    if begin && answer["replay"] != true {
        guard.spend(actor)?;
    }
    Ok(answer)
}

fn include_export(observation: &mut Option<Value>, result: &mut Value, bytes: &[u8]) {
    use base64::Engine as _;
    *observation = Some(json!({"export":"private_cyclonedx","sha256":sha256_hex(bytes)}));
    result["document"] = json!(crate::STANDARD.encode(bytes));
}

fn decide(tx: &mut Transaction<'_>, ctx: &mut Request<'_>, raw: Value) -> Rule<Value> {
    let auth = ctx.auth.as_ref().ok_or("assignment_required")?;
    if !hex(ctx.id, 32)
        || auth.project != ctx.project
        || !hex(&auth.review, 32)
        || !hex(&auth.assignment, 32)
        || !hex(&auth.plan, 64)
        || !hex(&auth.key, 64)
    {
        return Err("invalid_binding");
    }
    let actor = auth.assignment.as_str();
    let identity = canonical_json_sha256(&json!([actor, raw]));
    let op = serde_json::from_value::<Action>(raw);
    let mut view = None;
    let mut guard = if let Ok(Action::Start { ref principal }) = op {
        let bound: String = tx
            .query_one("SELECT digest FROM public.operator_binding WHERE singleton", &[])
            .and_then(|r| r.try_get(0))
            .map_err(|_| "operator_required")?;
        if bound != sha256_hex(auth.key.as_bytes()) || actor != ctx.id {
            return Err("operator_required");
        }
        if exists(tx, &auth.review).map_err(|_| "unavailable")? {
            let old = load(tx, &auth.review).map_err(|_| "unavailable")?;
            if old.root != actor
                || old.plan != auth.plan
                || old.accepted.get(ctx.id) != Some(&identity)
            {
                return Err("already_managed");
            }
            old
        } else {
            let current = ledger::protected(tx, ctx.project, ctx.rows, &auth.review, ctx.now, None)
                .map_err(|_| "unknown_review")?;
            let guard = Guard::new(auth, principal.clone(), &current)?;
            view = Some(current);
            guard
        }
    } else {
        let guard = load(tx, &auth.review).map_err(|_| "assignment_required")?;
        guard.authenticate(auth)?;
        guard
    };
    ctx.review = Some(auth.review.clone());
    ctx.actor = Some(actor.into());
    ctx.parent = guard.seats[actor].parent.clone();
    ctx.revision = Some(guard.revision.clone());
    let op = op.map_err(|_| "invalid_action")?;
    if let Action::Notice { host, event, turn } = &op {
        if !matches!(host.as_str(), "codex" | "claude" | "omp" | "direct")
            || !matches!(event.as_str(), "connected" | "child_stop" | "stop" | "interrupt")
            || !hex(turn, 64)
        {
            return Err("invalid_notice");
        }
        ctx.observation =
            Some(json!({"host":host,"event":event,"turn":sha256_hex(turn.as_bytes())}));
    }
    let read = matches!(
        op,
        Action::Report(_)
            | Action::Show
            | Action::Audit
            | Action::Sources { .. }
            | Action::Brief(_)
    );
    let track = !read && !matches!(op, Action::Worker { .. });
    let retry = track && guard.accepted.get(ctx.id) == Some(&identity);
    // A retry that must regenerate a private document needs a live grant before any work.
    let receipt_only = retry && !matches!(&op, Action::Examine { selected } if selected.save_sbom);
    guard.live(actor, ctx.now, read || receipt_only, matches!(op, Action::Resume))?;
    if !read && !receipt_only && !matches!(op, Action::Panel { .. }) && guard.panel_held(actor)? {
        return Err("panel_held");
    }
    if retry && ctx.now >= guard.seats[actor].expires {
        return Err("expired");
    }
    let root = actor == guard.root;
    worker::recover(tx, ctx.project, ctx.rows, ctx.now).map_err(|_| "unavailable")?;
    let mut view = match view {
        Some(v) => v,
        None => ledger::protected(tx, ctx.project, ctx.rows, &auth.review, ctx.now, None)
            .map_err(|_| "invalid_history")?,
    };
    if let Action::Report(query) = op {
        if !root {
            return Err("manager_required");
        }
        return report::run(tx, ctx, &guard, &view, *query);
    }
    if view["stop"] == "release_changed"
        || view["revision"] != guard.revision
        || view["policy"] != guard.policy
    {
        if matches!(op, Action::Show) && root {
            let impact = followup::impact(tx, ctx, &guard, &view)?;
            let stale: Vec<_> = impact
                .iter()
                .filter(|row| row["state"] == "stale" && row["citation"].is_string())
                .map(|row| {
                    json!({"question":row["question"],"citation":row["citation"],
                    "reason":"release_changed","revision":guard.revision,"policy":guard.policy})
                })
                .collect();
            return Ok(
                json!({"decision":"denied","reason":"plan_not_current","stale":stale,"impact":impact,
                "exceptions":guard.exceptions_at(ctx.now)}),
            );
        }
        return Err("plan_not_current");
    }
    if matches!(op, Action::Audit) {
        if !root {
            return Err("manager_required");
        }
        return audit(tx, &guard.review).map_err(|_| "unavailable");
    }
    if !read
        && !receipt_only
        && !view["reassessment"].is_null()
        && !matches!(op, Action::EndWithGaps)
    {
        return Err("review_superseded");
    }
    if track {
        if let Some(original) = guard.accepted.get(ctx.id) {
            if original != &identity {
                return Err("conflicting_request");
            }
            let mut result = json!({"replay":true,"view":guard.describe(actor,&view,ctx.now)});
            if let Action::Examine { selected } = &op {
                let q = policy::question(&view, &selected.question)?;
                if let Some(bytes) =
                    ledger::examine::sbom::restore(selected, &q["assessment"], actor, ctx.id)
                        .map_err(|_| "export_unavailable")?
                {
                    guard.live(
                        actor,
                        worker::clock(tx).map_err(|_| "unavailable")?,
                        false,
                        false,
                    )?;
                    include_export(&mut ctx.observation, &mut result, &bytes);
                }
            }
            return Ok(result);
        }
        if guard.accepted.len() >= 511 && !matches!(op, Action::EndWithGaps | Action::Close) {
            return Err("event_limit");
        }
    }
    let mut duplicate = false;
    let mut export = None;
    match op {
        Action::Start { .. } | Action::Show => {}
        Action::Sources { other } => {
            if !root {
                return Err("manager_required");
            }
            let mut views = vec![view];
            if let Some(second) = other {
                if second.project != ctx.project
                    || second.review == guard.review
                    || !hex(&second.review, 32)
                    || !hex(&second.key, 64)
                {
                    return Err("wrong_scope");
                }
                let peer = load(tx, &second.review).map_err(|_| "assignment_required")?;
                peer.authenticate(&second)?;
                if second.assignment != peer.root
                    || peer.revision != guard.revision
                    || peer.policy != guard.policy
                {
                    return Err("wrong_scope");
                }
                peer.live(&second.assignment, ctx.now, true, false)?;
                let peer_view =
                    ledger::protected(tx, ctx.project, ctx.rows, &second.review, ctx.now, None)
                        .map_err(|_| "invalid_history")?;
                if peer_view["subject"] != views[0]["subject"]
                    || peer_view["revision"] != guard.revision
                {
                    return Err("wrong_scope");
                }
                ctx.observation = Some(json!({"second_review":peer.review}));
                views.push(peer_view);
            }
            return ledger::examine::reports::sources(tx, &views).map_err(|_| "invalid_history");
        }
        Action::Brief(query) => {
            if !root {
                return Err("manager_required");
            }
            return brief::build(tx, ctx, &guard, &view, query);
        }
        Action::Panel { documents, event } => {
            let release = footprint::accepted(tx, ctx.project, ctx.rows, &guard.revision)
                .map_err(|_| "plan_not_current")?;
            let observation = guard.panel_event(actor, ctx, &view, &release, &documents, event)?;
            ctx.observation = Some(observation);
            let finished = worker::clock(tx).map_err(|_| "unavailable")?;
            guard.live(actor, finished, true, false)?;
            if finished >= guard.seats[actor].expires {
                return Err("expired");
            }
        }
        Action::Exception { entry } => {
            if !root {
                return Err("manager_required");
            }
            ctx.observation = Some(guard.acknowledge(entry, &view, ctx.now)?);
        }
        Action::ReviewerStatus { entry } => {
            if !root {
                return Err("manager_required");
            }
            guard.record_status(entry)?;
        }
        Action::Delegate { grant } => {
            guard.authorize_panel_grant(actor, &grant, &view)?;
            guard.grant(actor, ctx.id, grant, &view, ctx.now)?;
        }
        Action::Revoke { target } => guard.revoke(actor, &target)?,
        Action::Reassign { target, principal } => {
            let old = guard.seats.get(&target).ok_or("unknown_assignment")?;
            if old.parent.as_deref() != Some(actor) {
                return Err("outside_assignment");
            }
            let grant = Grant {
                role: old.role,
                question: old.question.clone(),
                limit: old.limit - old.used,
                seconds: old.expires - ctx.now,
                check: old.check,
                delegate: old.delegate,
                principal,
            };
            guard.authorize_panel_grant(actor, &grant, &view)?;
            guard.revoke(actor, &target)?;
            guard.grant(actor, ctx.id, grant, &view, ctx.now)?;
        }
        Action::Pause => guard.seats.get_mut(actor).ok_or("unknown_assignment")?.paused = true,
        Action::Resume => {
            if root && view["stop"] == "interrupted" {
                view = ledger::protected(
                    tx,
                    ctx.project,
                    ctx.rows,
                    &auth.review,
                    ctx.now,
                    Some(ctx.id),
                )
                .map_err(|_| "cannot_resume")?;
            }
            guard.seats.get_mut(actor).ok_or("unknown_assignment")?.paused = false;
        }
        Action::Notice { event, turn, .. } => {
            let notices = &mut guard.seats.get_mut(actor).ok_or("unknown_assignment")?.notices;
            let group = match event.as_str() {
                "stop" | "interrupt" => "terminal",
                _ => &event,
            };
            let key = canonical_json_sha256(&json!([turn, group]));
            if let Some(prior) = notices.get(&key) {
                if prior != &event {
                    return Err("conflicting_notice");
                }
                duplicate = true;
            } else {
                if notices.len() >= 16 {
                    return Err("notice_limit");
                }
                notices.insert(key, event);
            }
        }
        Action::Examine { selected } => {
            if root
                && selected.operation == "controls"
                && guard.panel.as_ref().is_some_and(|p| !p.excluded.contains(&selected.question))
            {
                return Err("specialist_required");
            }
            let seat = &guard.seats[actor];
            if !seat.check
                || seat.question.as_ref().is_some_and(|id| id != &selected.question)
                || !seat.role.examines(&policy::question(&view, &selected.question)?["criterion"])
            {
                return Err("outside_assignment");
            }
            guard.spend(actor)?;
            (view, export) =
                ledger::examine::run(tx, ctx.rows, &view, actor, ctx.id, selected, ctx.now)
                    .map_err(|_| "invalid_step")?;
            guard.live(actor, worker::clock(tx).map_err(|_| "unavailable")?, false, false)?;
        }
        Action::Worker { operation } => {
            let finish = matches!(*operation, worker::Operation::Finish { .. });
            if finish && guard.returned.get(ctx.id).is_some_and(|v| v != &identity) {
                return Err("conflicting_result");
            }
            let mut result = apply_worker(tx, ctx, &mut guard, actor, *operation)?;
            if finish {
                if result["replay"] == true && !guard.returned.contains_key(ctx.id) {
                    return Err("attempt_ended");
                }
                guard.returned.insert(ctx.id.into(), identity);
            }
            if result["receipt"]["outcome"]["state"] == "failed" {
                result["decision"] = json!("denied");
                result["reason"] = result["receipt"]["outcome"]["reason"].clone();
            }
            save(tx, &guard).map_err(|_| "unavailable")?;
            return Ok(result);
        }
        Action::Submit { question, worker, citation } => {
            if guard.panel.as_ref().is_some_and(|p| p.members.contains_key(actor)) {
                return Err("panel_reply_required");
            }
            guard.submit(actor, &view, &question, &worker, &citation)?
        }
        Action::Attest { digest } => {
            if guard.seats[actor].role != Role::Close {
                return Err("independent_close_required");
            }
            if !guard.gaps(&view, false).is_empty() || guard.digest(&view) != digest {
                return Err("closing_prerequisites");
            }
            guard.seats.get_mut(actor).ok_or("unknown_assignment")?.reply =
                Some(json!({"digest":digest}));
        }
        Action::Close | Action::EndWithGaps => {
            if !root {
                return Err("manager_required");
            }
            let gaps = guard.gaps(&view, true);
            if matches!(op, Action::Close) && !gaps.is_empty() {
                return Ok(
                    json!({"decision":"denied","reason":"requirements_unmet","requirements":gaps}),
                );
            }
            if !view["pending"].is_null() {
                return Err("pending_attempt");
            }
            guard.status =
                if matches!(op, Action::Close) { "completed" } else { "ended_with_gaps" }.into();
        }
        Action::Audit | Action::Report(_) => return Err("invalid_action"),
    }
    if track && !duplicate {
        guard.accepted.insert(ctx.id.into(), identity);
        save(tx, &guard).map_err(|_| "unavailable")?;
    }
    let mut result = json!({"view":guard.describe(actor,&view,ctx.now),"replay":duplicate});
    if let Some(bytes) = export {
        include_export(&mut ctx.observation, &mut result, &bytes);
    }
    Ok(result)
}

pub(super) fn execute(
    client: &mut Client,
    project: &str,
    rows: &[Record],
    request: &str,
    auth: Option<Authority>,
    operation: Value,
) -> Result<Value> {
    let mut tx = client.transaction()?;
    footprint::lock(&mut tx)?;
    let mut ctx = Request {
        project,
        rows,
        id: request,
        auth,
        now: worker::clock(&mut tx)?,
        action: action_name(&operation),
        observation: None,
        actor: None,
        parent: None,
        revision: None,
        review: None,
    };
    let mut change = tx.transaction()?;
    let mut result = match decide(&mut change, &mut ctx, operation) {
        Ok(mut body) => {
            change.commit()?;
            if body.get("decision").is_none() {
                body["decision"] = json!("allowed");
                body["reason"] = json!("accepted");
            }
            body
        }
        Err(reason) => {
            change.rollback()?;
            json!({"decision":"denied","reason":reason})
        }
    };
    result["project"] = json!(project);
    journal(&mut tx, &ctx, &mut result)?;
    tx.commit()?;
    Ok(result)
}

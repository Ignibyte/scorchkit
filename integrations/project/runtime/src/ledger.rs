//! Release projection over verified project worker receipts. Ready work is inert.
use super::{footprint, hex, worker, Client, Record, Result, STANDARD};
use base64::Engine as _;
use postgres::Transaction;
use scorchkit_core::canonical_json_sha256;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(super) mod examine;
mod plan;
use plan::{Plan, Question};

const MAX_EVENTS: usize = 128;

#[derive(Deserialize, Serialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct Work {
    pub review: String,
    pub parent: String,
    pub question: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Operation {
    Open { request: String, input: String },
    List,
    Show { review: String },
    Pause { review: String, parent: String, request: String },
    Resume { review: String, parent: String, request: String },
    Link { review: String, parent: String, request: String, question: String, worker: String },
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Examine {
        question: String,
        assignment: String,
        result: Value,
    },
    Start {
        question: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assignment: Option<String>,
    },
    Link {
        question: String,
        worker: String,
        receipt: String,
    },
    Settle {
        worker: String,
        receipt: String,
    },
    Pause,
    Resume,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    request: String,
    parent: String,
    time: i64,
    action: Action,
}

struct State {
    review: String,
    plan: Plan,
    opened: i64,
    identity: String,
    history: Vec<Event>,
    pending: Option<(String, String)>,
    pause: Option<&'static str>,
    calls: u32,
    late: bool,
    proofs: BTreeMap<String, Value>,
    assessments: BTreeMap<String, Value>,
    failed: BTreeMap<String, String>,
}

impl State {
    fn open(review: &str, plan: Plan, opened: i64) -> Result<Self> {
        if !hex(review, 32) || opened <= 0 || opened.checked_add(plan.seconds).is_none() {
            return Err("invalid review".into());
        }
        plan.validate()?;
        let identity = canonical_json_sha256(&json!([review, opened, plan]));
        Ok(Self {
            review: review.into(),
            plan,
            opened,
            identity,
            history: vec![],
            pending: None,
            pause: None,
            calls: 0,
            late: false,
            proofs: BTreeMap::new(),
            assessments: BTreeMap::new(),
            failed: BTreeMap::new(),
        })
    }

    fn deadline(&self) -> i64 {
        self.opened + self.plan.seconds
    }

    fn missing<'a>(&self, q: &'a Question) -> Vec<&'a str> {
        q.depends_on.iter().filter(|d| !self.proofs.contains_key(*d)).map(String::as_str).collect()
    }

    fn eligible(&self, q: &Question) -> bool {
        !self.proofs.contains_key(&q.id)
            && !self.failed.contains_key(&q.id)
            && q.criterion.gap().is_none()
            && self.missing(q).is_empty()
    }

    fn stop(&self, now: i64) -> Option<&'static str> {
        if self.proofs.len() == self.plan.questions.len() {
            let mut formal = self.proofs.values().filter(|p| p["kind"] == "controls").peekable();
            if formal.peek().is_some() && formal.all(|p| p["scope"] == "policy_exclusion") {
                Some("confirm_applicable_controls")
            } else {
                Some("criteria_satisfied")
            }
        } else if self.pending.is_some() {
            Some("in_progress")
        } else if self.history.len() >= MAX_EVENTS - 1 {
            Some("history_limit")
        } else if self.late {
            Some("deadline_reached")
        } else if self.calls >= self.plan.limit {
            Some("attempt_limit")
        } else if self.pause.is_some() {
            self.pause
        } else if !self.plan.questions.iter().any(|q| self.eligible(q)) {
            Some("no_new_work")
        } else if now >= self.deadline() {
            Some("deadline_reached")
        } else {
            None
        }
    }

    fn linkable(&self, q: &Question, now: i64) -> bool {
        self.history.len() < MAX_EVENTS
            && self.pending.is_none()
            && self.pause.is_none()
            && now < self.deadline()
            && !self.proofs.contains_key(&q.id)
            && q.criterion.input().is_some()
            && self.missing(q).is_empty()
    }

    fn show(&self, now: i64, current: bool, replay: bool, capacity: Option<&'static str>) -> Value {
        // A full worker journal limits worker calls. In-process evidence uses the release log.
        let independent =
            self.plan.questions.iter().any(|q| self.eligible(q) && q.criterion.input().is_none());
        let stop = if current {
            self.stop(now).or(if independent { None } else { capacity })
        } else {
            Some("release_changed")
        };
        let mut ready = vec![];
        let mut questions = vec![];
        for q in &self.plan.questions {
            let missing = self.missing(q);
            let reason = if self.proofs.contains_key(&q.id) {
                None
            } else if let Some(failure) = self.failed.get(&q.id) {
                Some(failure.as_str())
            } else if !missing.is_empty() {
                Some("dependency_unresolved")
            } else if let Some(gap) = q.criterion.gap() {
                Some(gap)
            } else if stop.is_some() {
                stop
            } else if q.criterion.input().is_some() && capacity.is_some() {
                capacity
            } else {
                ready.push(&q.id);
                Some("ready")
            };
            questions.push(json!({"id":q.id,"criterion":q.criterion,"depends_on":q.depends_on,
                "blocked_by":missing,"reason":reason,"can_link":current&&self.linkable(q,now),"assessment":self.assessments.get(&q.id),"proof":self.proofs.get(&q.id)}));
        }
        json!({"schema":"scorchkit.release-view/v1","project":self.plan.project,"review":self.review,
            "revision":self.plan.revision,"policy":self.plan.policy,"subject":self.plan.subject,"goal":self.plan.goal,
            "identity":self.identity,"opened":self.opened,"deadline":self.deadline(),
            "expired":now>=self.deadline(),"subject_association":"declared","capacity_gap":capacity,
            "limit":self.plan.limit,"attempts":self.calls,"remaining":self.plan.limit-self.calls,
            "ready":ready,"questions":questions,"unresolved":questions.len()-self.proofs.len(),"stop":stop,
            "pending":self.pending.as_ref().map(|(q,r)|json!({"question":q,"request":r})),
            "history":self.history,"replay":replay})
    }

    fn append(&mut self, tx: &mut Transaction<'_>, rows: &[Record], event: Event) -> Result<()> {
        self.apply(tx, rows, event)?;
        let data = serde_json::to_value(self.history.last())?;
        tx.execute(
            "INSERT INTO review.review_events VALUES ($1,$2,$3,$4)",
            &[&self.review, &i32::try_from(self.history.len())?, &data, &self.identity],
        )?;
        Ok(())
    }

    fn apply(&mut self, tx: &mut Transaction<'_>, rows: &[Record], event: Event) -> Result<()> {
        if !hex(&event.request, 32)
            || event.request == self.review
            || event.parent != self.identity
            || self.history.iter().any(|e| e.request == event.request)
            || self.history.len() >= MAX_EVENTS
            || event.time < self.history.last().map_or(self.opened, |e| e.time)
        {
            return Err("stale or invalid event".into());
        }
        let stop = self.stop(event.time);
        match &event.action {
            Action::Examine { question, assignment, result } => {
                self.apply_examination(&event, question, assignment, result)?;
            }
            Action::Start { question, .. } => {
                if stop.is_some()
                    || !self.eligible(self.plan.find(question)?)
                    || self.history.len() + 2 > MAX_EVENTS
                {
                    return Err("question unavailable".into());
                }
                self.calls += 1;
                self.pending = Some((question.clone(), event.request.clone()));
            }
            Action::Link { question, worker, receipt: expected } => {
                if !self.linkable(self.plan.find(question)?, event.time) {
                    return Err("not eligible".into());
                }
                let receipt = worker::receipt(tx, worker, &self.plan.project, rows)?;
                if canonical_json_sha256(&receipt) != *expected
                    || !receipt["attempt"]["scope"]["work"].is_null()
                    || receipt["outcome"]["state"] != "completed"
                {
                    return Err("requires original observation".into());
                }
                self.resolve(question, &receipt)?;
            }
            Action::Settle { worker, receipt } => {
                let (question, request) = self.pending.take().ok_or("no pending request")?;
                let proof = worker::receipt(tx, worker, &self.plan.project, rows)?;
                let mut expected = json!({"review":self.review,"question":question,"parent":self.history.last().map(|e|&e.parent)});
                if let Some(Action::Start { assignment: Some(actor), .. }) =
                    self.history.last().map(|e| &e.action)
                {
                    expected["assignment"] = json!(actor);
                }
                if worker != &request
                    || canonical_json_sha256(&proof) != *receipt
                    || proof["attempt"]["scope"]["work"] != expected
                {
                    return Err("wrong result".into());
                }
                self.resolve(&question, &proof)?;
            }
            Action::Pause if stop.is_none() => self.pause = Some("operator_pause"),
            Action::Resume
                if self.pause.is_some() && self.pause == stop && event.time < self.deadline() =>
            {
                self.pause = None
            }
            _ => return Err("review stopped".into()),
        }
        self.identity = canonical_json_sha256(&json!([self.review, event]));
        self.history.push(event);
        Ok(())
    }

    fn resolve(&mut self, question: &str, receipt: &Value) -> Result<()> {
        let q = self.plan.find(question)?;
        let (format, sha) = q.criterion.input().ok_or("not an inventory question")?;
        let attempt = &receipt["attempt"];
        let scope = &attempt["scope"];
        let outcome = &receipt["outcome"];
        if scope["revision"] != self.plan.revision
            || scope["policy"] != self.plan.policy
            || scope["project"] != self.plan.project
            || scope["inventory"] != sha
            || scope["format"] != format.id()
            || scope["name"] != "inventory_scan"
        {
            return Err("foreign observation".into());
        }
        if outcome["state"] == "failed" {
            self.late = outcome["finished"].as_i64().ok_or("missing finish")? >= self.deadline();
            let reason = outcome["reason"].as_str().ok_or("missing reason")?;
            if reason == "interrupted" {
                self.pause = Some("interrupted");
            } else {
                self.failed.insert(question.into(), reason.into());
            }
            return Ok(());
        }
        let citation = outcome["evidence"]["citation"].as_str().ok_or("missing evidence")?;
        let review = super::verified_count(&self.plan.project, format, sha, citation)?;
        self.proofs.insert(question.into(),json!({"kind":"inventory_count","scope":"selected_bytes","subject_association":"declared","request":attempt["request"],
            "assignment":scope["work"]["assignment"],"position":outcome["position"],"finished":outcome["finished"],"citation":citation,"packages":outcome["evidence"]["packages"],
            "run":review.run.identity()?,"ledger":review.ledger.identity,"purpose":review.run.task().purpose}));
        Ok(())
    }
}

fn load(tx: &mut Transaction<'_>, project: &str, rows: &[Record], review: &str) -> Result<State> {
    if !hex(review, 32) {
        return Err("invalid review id".into());
    }
    let root =
        tx.query_one("SELECT plan,opened,identity FROM review.reviews WHERE id=$1", &[&review])?;
    let plan: Plan = serde_json::from_value(root.try_get(0)?)?;
    let mut state = State::open(review, plan, root.try_get(1)?)?;
    if project != state.plan.project
        || root.try_get::<_, String>(2)? != state.identity
        || !footprint::subject(
            tx,
            project,
            rows,
            &state.plan.revision,
            &state.plan.policy,
            &state.plan.subject,
        )?
    {
        return Err("review mismatch".into());
    }
    for item in tx.query("SELECT ordinal,data,identity FROM review.review_events WHERE review_id=$1 ORDER BY ordinal LIMIT 129",&[&review])?{
        let event:Event=serde_json::from_value(item.try_get(1)?)?;
        state.apply(tx,rows,event)?;
        if usize::try_from(item.try_get::<_,i32>(0)?)?!=state.history.len() || item.try_get::<_,String>(2)?!=state.identity{
            return Err("invalid review event".into());
        }
    }
    Ok(state)
}

fn settle(tx: &mut Transaction<'_>, state: &mut State, rows: &[Record], now: i64) -> Result<()> {
    if let Some((_, request)) = &state.pending {
        let proof = worker::receipt(tx, request, &state.plan.project, rows)?;
        if !proof["outcome"].is_null() {
            let receipt = canonical_json_sha256(&proof);
            let action = Action::Settle { worker: request.clone(), receipt };
            let request = canonical_json_sha256(&json!(["resolution", state.identity, action]))
                [..32]
                .to_owned();
            let event = Event { request, parent: state.identity.clone(), time: now, action };
            state.append(tx, rows, event)?;
        }
    }
    Ok(())
}

/// Called inside the worker's start transaction. A refusal rolls back both reservations.
pub(super) fn reserve(
    tx: &mut Transaction<'_>,
    rows: &[Record],
    work: &Work,
    attempt: &Value,
    now: i64,
) -> Result<()> {
    let scope = &attempt["scope"];
    let project = scope["project"].as_str().ok_or("missing project")?;
    let mut state = load(tx, project, rows, &work.review)?;
    let (format, sha) =
        state.plan.find(&work.question)?.criterion.input().ok_or("missing input")?;
    if scope["revision"] != state.plan.revision
        || scope["policy"] != state.plan.policy
        || scope["format"] != format.id()
        || scope["inventory"] != sha
        || scope["name"] != "inventory_scan"
    {
        return Err("wrong question scope".into());
    }
    let request = attempt["request"].as_str().ok_or("missing request")?.to_owned();
    let action =
        Action::Start { question: work.question.clone(), assignment: work.assignment.clone() };
    state.append(tx, rows, Event { request, parent: work.parent.clone(), time: now, action })
}

pub(super) fn live(
    tx: &mut Transaction<'_>,
    rows: &[Record],
    project: &str,
    work: &Work,
    request: &str,
    now: i64,
) -> Result<bool> {
    let state = load(tx, project, rows, &work.review)?;
    Ok(now < state.deadline()
        && state.pending.as_ref().is_some_and(|(q, r)| q == &work.question && r == request))
}

fn open(
    tx: &mut Transaction<'_>,
    rows: &[Record],
    project: &str,
    request: &str,
    input: &str,
    now: i64,
) -> Result<(State, bool)> {
    let plan = Plan::parse(&STANDARD.decode(input)?)?;
    let state = State::open(request, plan, now)?;
    if project != state.plan.project {
        return Err("wrong project".into());
    }
    if tx.query_opt("SELECT 1 FROM review.reviews WHERE id=$1", &[&request])?.is_some() {
        let old = load(tx, project, rows, request)?;
        if old.plan != state.plan {
            return Err("review id conflict".into());
        }
        return Ok((old, true));
    }
    let (revision, policy) = footprint::current(tx, project, rows)?;
    if revision.as_ref() != Some(&state.plan.revision)
        || policy.as_ref() != Some(&state.plan.policy)
        || !footprint::subject(
            tx,
            project,
            rows,
            &state.plan.revision,
            &state.plan.policy,
            &state.plan.subject,
        )?
    {
        return Err("wrong release".into());
    }
    let count: i64 = tx.query_one("SELECT COUNT(*) FROM review.reviews", &[])?.try_get(0)?;
    if count >= 128 {
        return Err("review limit".into());
    }
    let data = serde_json::to_value(&state.plan)?;
    tx.execute(
        "INSERT INTO review.reviews VALUES ($1,$2,$3,$4)",
        &[&request, &data, &now, &state.identity],
    )?;
    Ok((state, false))
}

pub(super) fn protected(
    tx: &mut Transaction<'_>,
    project: &str,
    rows: &[Record],
    review: &str,
    now: i64,
    resume: Option<&str>,
) -> Result<Value> {
    let mut state = load(tx, project, rows, review)?;
    settle(tx, &mut state, rows, now)?;
    let (revision, policy) = footprint::current(tx, project, rows)?;
    let current = revision.as_ref() == Some(&state.plan.revision)
        && policy.as_ref() == Some(&state.plan.policy);
    if let Some(request) = resume {
        if current && state.pause.is_some() {
            let event = Event {
                request: request.into(),
                parent: state.identity.clone(),
                time: now,
                action: Action::Resume,
            };
            state.append(tx, rows, event)?;
        }
    }
    let mut view = state.show(now, current, false, worker::capacity(tx, rows)?);
    examine::recheck::refresh(tx, &mut view)?;
    Ok(view)
}

pub(super) fn execute(
    client: &mut Client,
    project: &str,
    rows: &[Record],
    op: Operation,
) -> Result<Value> {
    let mut tx = client.transaction()?;
    footprint::lock(&mut tx)?;
    let now = worker::clock(&mut tx)?;
    worker::recover(&mut tx, project, rows, now)?;
    let review = match &op {
        Operation::List => None,
        Operation::Open { request, .. } => Some(request),
        Operation::Show { review }
        | Operation::Link { review, .. }
        | Operation::Pause { review, .. }
        | Operation::Resume { review, .. } => Some(review),
    };
    if let Some(id) = review {
        if super::managed::exists(&mut tx, id)? {
            return Err("assignment required".into());
        }
    }
    if matches!(op, Operation::List) {
        let mut reviews = Vec::new();
        for row in
            tx.query("SELECT id FROM review.reviews WHERE NOT EXISTS (SELECT 1 FROM review.managed WHERE review_id=id) ORDER BY opened DESC,id LIMIT 129", &[])?
        {
            let id: String = row.try_get(0)?;
            if !hex(&id, 32) || reviews.len() >= 128 {
                return Err("invalid review index".into());
            }
            reviews.push(id);
        }
        tx.commit()?;
        return Ok(json!({"project":project,"reviews":reviews}));
    }
    let mut update = None;
    let (mut state, mut replay) = match op {
        Operation::Open { request, input } => open(&mut tx, rows, project, &request, &input, now)?,
        other => {
            let id = match other {
                Operation::Show { review } => review,
                Operation::Pause { review, parent, request } => {
                    update = Some((parent, request, Action::Pause));
                    review
                }
                Operation::Resume { review, parent, request } => {
                    update = Some((parent, request, Action::Resume));
                    review
                }
                Operation::Link { review, parent, request, question, worker } => {
                    let receipt =
                        canonical_json_sha256(&worker::receipt(&mut tx, &worker, project, rows)?);
                    update = Some((parent, request, Action::Link { question, worker, receipt }));
                    review
                }
                _ => unreachable!(),
            };
            (load(&mut tx, project, rows, &id)?, false)
        }
    };
    settle(&mut tx, &mut state, rows, now)?;
    let (revision, policy) = footprint::current(&mut tx, project, rows)?;
    let current = revision.as_ref() == Some(&state.plan.revision)
        && policy.as_ref() == Some(&state.plan.policy);
    if let Some((parent, request, action)) = update {
        if let Some(old) = state.history.iter().find(|e| e.request == request) {
            if old.parent != parent || old.action != action {
                return Err("conflicting retry".into());
            }
            replay = true;
        } else {
            if !current {
                return Err("review superseded".into());
            }
            state.append(&mut tx, rows, Event { request, parent, time: now, action })?;
        }
    }
    let answer = state.show(now, current, replay, worker::capacity(&mut tx, rows)?);
    tx.commit()?;
    Ok(answer)
}

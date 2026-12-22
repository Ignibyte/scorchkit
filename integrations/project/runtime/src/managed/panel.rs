//! Session and receipt binding for a single offline specialist round. The original
//! controls reader mints the assignment IDs and reconciles every cumulative reply.
use super::{policy::question, Grant, Guard, Role, Rule};
use crate::{imported::hex, ledger::examine::controls::Documents};
use scorchkit_core::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recipient {
    question: String,
    session: String,
    evidence: String,
    principal: String,
    #[serde(default)]
    delegate: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Opinion {
    Supports,
    Disputes,
    NeedsContext,
}

impl Opinion {
    fn rationale(self) -> &'static str {
        match self {
            Self::Supports => "The cited cases support the recorded assessment.",
            Self::Disputes => "The reviewer disputes the interpretation of the cited cases.",
            Self::NeedsContext => "The cited cases need additional context.",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Gap {
    Interrupted,
    TimedOut,
    Refused,
    RefusedWithoutReason,
    PolicyDenied,
    Unavailable,
    Failed,
    BudgetExhausted,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Step {
    Open { round_id: Uuid, manager_session: String, members: Vec<Recipient> },
    Opinion { assignment: String, citation: String, opinion: Opinion },
    Gap { assignment: String, reason: Gap },
    Resume { assignment: String },
    Appoint { assignment: String, session: String, principal: String },
    Closing { assignment: String, digest: String, accept: bool },
}

#[derive(Deserialize, Serialize)]
pub(super) struct Member {
    question: String,
    session: String,
    control: String,
    evidence: String,
    assignment: String,
    skill: String,
    skill_sha256: String,
    gap: Option<Gap>,
    events: Vec<Value>,
    opinion: Option<Opinion>,
    citation: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Closing {
    assignment: String,
    skill_sha256: String,
    seat: Option<String>,
    session: Option<String>,
    accepted: Option<bool>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Round {
    round_id: Uuid,
    manager_session: String,
    pub members: BTreeMap<String, Member>,
    pub excluded: BTreeSet<String>,
    closing: Option<Closing>,
}

fn seat_id(request: &str, label: &str) -> String {
    sha256_hex(format!("panel/v1:{request}:{label}").as_bytes())[..32].into()
}

impl Round {
    pub fn describe(&self, actor: &str, global: bool) -> Value {
        if !global {
            return self
                .members
                .get(actor)
                .map(|m| json!({"round_id":self.round_id,"own":m}))
                .unwrap_or_default();
        }
        let sources: BTreeSet<_> = self.members.values().map(|m| &m.evidence).collect();
        let returned = self.members.values().filter(|m| m.opinion.is_some()).count();
        json!({"round_id":self.round_id,"members":self.members,"closing":self.closing,
            "manager_session":self.manager_session,"session_origin":"operator_declared",
            "excluded":self.excluded,"returned":returned,"distinct_sources":sources.len()})
    }

    fn input(&self) -> Value {
        let mut briefs = vec![];
        let mut replies = vec![];
        let mut gaps = vec![];
        for member in self.members.values() {
            briefs.push(json!({"control":member.control,"evidence":member.evidence}));
            if let Some(opinion) = member.opinion {
                replies.push(json!({"control":member.control,"assignment":member.assignment,
                    "opinion":opinion,"author_sha256":member.session,"rationale":opinion.rationale()}));
            }
            if let Some(reason) = member.gap {
                gaps.push(json!({"control":member.control,"assignment":member.assignment,"reason":reason}));
            }
        }
        let closing=self.closing.as_ref().and_then(|c|c.accepted.map(|ok|json!({
            "assignment":c.assignment,"author_sha256":c.session,
            "summary":if ok {"The reviewer accepts the formal interpretations."}else{"The reviewer requests follow-up."}
        })));
        json!({"round_id":self.round_id,"briefs":briefs,"replies":replies,"gaps":gaps,"closing":closing})
    }

    fn reconcile(&mut self, report: &Value, view: &Value) -> Rule<()> {
        for q in view["questions"].as_array().ok_or("invalid_plan")? {
            let id = q["id"].as_str().ok_or("wrong_question")?;
            if q["criterion"]["kind"] == "controls"
                && !self.members.values().any(|m| m.question == id)
            {
                let control = q["criterion"]["control"].as_str().ok_or("wrong_question")?;
                if report["coverage"][control] != "excluded" {
                    return Err("invalid_roster");
                }
                self.excluded.insert(id.to_owned());
            }
        }
        for m in self.members.values_mut() {
            let row = &report["panel"]["assignments"][&m.control];
            let id = row["id"].as_str().ok_or("missing_assignment")?;
            if !m.assignment.is_empty() && m.assignment != id {
                return Err("stale_assignment");
            }
            if !report["checks"].as_object().is_some_and(|checks| {
                checks.values().any(|check| {
                    check["claim"]["control"] == m.control
                        && check["claim"]["evidence"] == m.evidence
                        && matches!(
                            check["decision"].as_str(),
                            Some(
                                "verified_pass" | "reported_failure" | "incomplete" | "unverified"
                            )
                        )
                })
            }) {
                return Err("wrong_evidence");
            }
            m.assignment = id.into();
            m.skill = row["skill"].as_str().ok_or("missing_skill")?.into();
            m.skill_sha256 = row["skill_sha256"].as_str().ok_or("missing_skill")?.into();
        }
        let close = &report["panel"]["closing"];
        match (&self.closing, close["id"].as_str()) {
            (None, None) => {}
            (None, Some(id)) => {
                self.closing = Some(Closing {
                    assignment: id.into(),
                    skill_sha256: close["skill_sha256"].as_str().ok_or("missing_skill")?.into(),
                    seat: None,
                    session: None,
                    accepted: None,
                })
            }
            (Some(old), Some(id)) if old.assignment == id => {}
            _ => return Err("stale_closing"),
        }
        Ok(())
    }

    fn member(&mut self, actor: &str, id: &str) -> Rule<&mut Member> {
        self.members.get_mut(actor).filter(|m| m.assignment == id).ok_or("stale_assignment")
    }
}

struct Context<'a> {
    actor: &'a str,
    id: &'a str,
    now: i64,
    view: &'a Value,
}

impl Guard {
    pub fn panel_held(&self, actor: &str) -> Rule<bool> {
        let Some(round) = &self.panel else { return Ok(false) };
        Ok(self
            .chain(actor)?
            .iter()
            .any(|id| round.members.get(id).is_some_and(|m| m.gap.is_some())))
    }

    pub fn authorize_panel_grant(&self, actor: &str, g: &Grant, view: &Value) -> Rule<()> {
        if self.panel.is_some() {
            if g.role == Role::Close {
                return Err("panel_appointment_required");
            }
            if actor == self.root
                && g.question.as_deref().is_some_and(|id| {
                    question(view, id).is_ok_and(|q| q["criterion"]["kind"] == "controls")
                })
            {
                return Err("panel_assignment_exists");
            }
        }
        Ok(())
    }

    pub fn panel_gaps(&self, view: &Value, gaps: &mut Vec<Value>) {
        let Some(panel) = &self.panel else {
            if view["questions"]
                .as_array()
                .is_some_and(|qs| qs.iter().any(|q| q["proof"]["scope"] == "formal_control"))
            {
                gaps.push(json!({"reason":"panel_required"}));
            }
            return;
        };
        for (id, m) in &panel.members {
            let reason = if self.seats[id].revoked {
                Some("panel_cancelled")
            } else {
                match m.opinion {
                    None => Some("panel_reply_required"),
                    Some(Opinion::Disputes) => Some("disputed"),
                    Some(Opinion::NeedsContext) => Some("needs_context"),
                    Some(Opinion::Supports) => None,
                }
            };
            if let Some(reason) = reason {
                gaps.push(
                    json!({"reason":reason,"assignment":id,"question":m.question,"gap":m.gap}),
                );
            }
        }
        let reason = match &panel.closing {
            None => return,
            Some(c) if c.seat.is_none() => "appoint_closer",
            Some(c) if c.seat.as_ref().is_some_and(|id| self.seats[id].revoked) => {
                "panel_cancelled"
            }
            Some(c) => match c.accepted {
                None => "panel_closing_required",
                Some(false) => "panel_hold",
                Some(true) => return,
            },
        };
        gaps.push(json!({"reason":reason}));
    }

    fn open_round(
        &mut self,
        ctx: &Context<'_>,
        round_id: Uuid,
        manager_session: String,
        recipients: Vec<Recipient>,
    ) -> Rule<Round> {
        if ctx.actor != self.root
            || self.panel.is_some()
            || self.seats.len() != 1
            || !hex(&manager_session, 64)
            || round_id.is_nil()
            || !(1..=4).contains(&recipients.len())
            || !ctx.view["history"].as_array().is_some_and(Vec::is_empty)
        {
            return Err("invalid_round");
        }
        let n = ctx.view["questions"]
            .as_array()
            .ok_or("invalid_plan")?
            .iter()
            .filter(|q| q["criterion"]["kind"] == "controls")
            .count();
        if recipients.len() > n || n > self.seats[ctx.actor].limit as usize {
            return Err("invalid_roster");
        }
        let mut members = BTreeMap::new();
        let mut sessions = BTreeSet::from([manager_session.clone()]);
        for r in recipients {
            let q = question(ctx.view, &r.question)?;
            if q["criterion"]["kind"] != "controls"
                || !hex(&r.session, 64)
                || !sessions.insert(r.session.clone())
                || !hex(&r.evidence, 64)
            {
                return Err("invalid_participant");
            }
            let control = q["criterion"]["control"].as_str().ok_or("wrong_question")?;
            let role = serde_json::from_value(json!(control.to_ascii_lowercase()))
                .map_err(|_| "wrong_question")?;
            let id = seat_id(ctx.id, &r.question);
            let grant = Grant {
                role,
                question: Some(r.question.clone()),
                principal: r.principal,
                seconds: self.seats[ctx.actor].expires - ctx.now,
                limit: 1,
                check: true,
                delegate: r.delegate,
            };
            self.grant(ctx.actor, &id, grant, ctx.view, ctx.now)?;
            members.insert(
                id,
                Member {
                    question: r.question,
                    session: r.session,
                    evidence: r.evidence,
                    control: control.into(),
                    assignment: String::new(),
                    skill: String::new(),
                    skill_sha256: String::new(),
                    gap: None,
                    events: vec![],
                    opinion: None,
                    citation: None,
                },
            );
        }
        Ok(Round { round_id, manager_session, members, excluded: BTreeSet::new(), closing: None })
    }

    fn return_opinion(
        &mut self,
        ctx: &Context<'_>,
        m: &mut Member,
        citation: String,
        opinion: Opinion,
    ) -> Rule<()> {
        if m.gap.is_some() {
            return Err("panel_held");
        }
        let q = question(ctx.view, &m.question)?;
        let a = &q["assessment"];
        let source = a["assignment"].as_str().ok_or("observation_required")?;
        if !self.below(source, ctx.actor)
            || a["citation"] != citation
            // The replay validates membership of the selected artifact in this exact
            // control input even when the aggregate represents multiple sources.
            || a["input"] != q["criterion"]["sha256"]
            || (a["evidence"]!=m.evidence && a["sources"].as_u64().is_none_or(|n| n <= 1))
            || a["control"] != m.control
            || self.seats[source].revoked
        {
            return Err("observation_required");
        }
        if self
            .seats
            .values()
            .any(|s| s.parent.as_deref() == Some(ctx.actor) && !s.revoked && s.reply.is_none())
        {
            return Err("child_reply_required");
        }
        let reply = json!({"question":m.question,"request":a["request"],"citation":citation,"opinion":opinion});
        self.seats.get_mut(ctx.actor).ok_or("unknown_assignment")?.reply = Some(reply);
        m.opinion = Some(opinion);
        m.citation = Some(citation);
        Ok(())
    }

    fn update_round(&mut self, ctx: &Context<'_>, step: Step) -> Rule<(Round, &'static str)> {
        if let Step::Open { round_id, manager_session, members } = step {
            return Ok((self.open_round(ctx, round_id, manager_session, members)?, "open"));
        }
        let digest = self.digest(ctx.view);
        let mut round = self.panel.take().ok_or("missing_panel")?;
        let event = match step {
            Step::Opinion { assignment, citation, opinion } => {
                let m = round.member(ctx.actor, &assignment)?;
                self.return_opinion(ctx, m, citation, opinion)?;
                "opinion"
            }
            Step::Gap { assignment, reason } => {
                let m = round.member(ctx.actor, &assignment)?;
                if m.gap.is_some() || m.events.len() >= 16 {
                    return Err("panel_held");
                }
                m.gap = Some(reason);
                m.events.push(json!({"gap":reason,"time":ctx.now}));
                "gap"
            }
            Step::Resume { assignment } => {
                let m = round.member(ctx.actor, &assignment)?;
                if !matches!(m.gap, Some(Gap::Interrupted | Gap::TimedOut | Gap::Unavailable)) {
                    return Err("panel_held");
                }
                m.gap = None;
                m.events.push(json!({"resumed":ctx.now}));
                "resume"
            }
            Step::Appoint { assignment, principal, session } => {
                if ctx.actor != self.root {
                    return Err("manager_required");
                }
                if !hex(&session, 64)
                    || session == round.manager_session
                    || round.members.values().any(|m| m.session == session)
                {
                    return Err("independent_close_required");
                }
                let close = round
                    .closing
                    .as_mut()
                    .filter(|c| c.assignment == assignment && c.seat.is_none())
                    .ok_or("closing_prerequisites")?;
                let id = seat_id(ctx.id, "close");
                let grant = Grant {
                    role: Role::Close,
                    question: None,
                    principal,
                    limit: 0,
                    check: false,
                    delegate: false,
                    seconds: self.seats[ctx.actor].expires - ctx.now,
                };
                self.grant(ctx.actor, &id, grant, ctx.view, ctx.now)?;
                close.seat = Some(id);
                close.session = Some(session);
                "appoint"
            }
            Step::Closing { assignment, digest: observed, accept } => {
                let close = round
                    .closing
                    .as_mut()
                    .filter(|c| {
                        c.assignment == assignment
                            && c.seat.as_deref() == Some(ctx.actor)
                            && c.accepted.is_none()
                            && observed == digest
                    })
                    .ok_or("closing_prerequisites")?;
                close.accepted = Some(accept);
                "closing"
            }
            Step::Open { .. } => return Err("invalid_round"),
        };
        Ok((round, event))
    }

    pub fn panel_event(
        &mut self,
        actor: &str,
        request: &super::Request<'_>,
        view: &Value,
        release: &Value,
        documents: &Documents,
        event: Step,
    ) -> Rule<Value> {
        let ctx = Context { actor, id: request.id, now: request.now, view };
        let (mut round, event) = self.update_round(&ctx, event)?;
        let report = documents.replay(view, release, round.input())?;
        round.reconcile(&report, view)?;
        let observation = json!({"event":event,"round":round.round_id,"returned":report["handoff"]["returned"],
            "closing":report["handoff"]["closing"]});
        self.panel = Some(round);
        Ok(observation)
    }
}

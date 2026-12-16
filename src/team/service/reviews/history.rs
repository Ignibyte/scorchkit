//! Checked append-only history. A rejected edit consumes no accepted revision.
use super::{
    clean, conflict, corrupt, denied, internal, invalid, inventory, missing, sha256_hex, Decision,
    Event, Outcome, Result, Review, ReviewAction as Action, ReviewRequest, ReviewResponse, Stage,
    TeamSession, UtcTimestamp, SCHEMA,
};
use scorchkit_control::{TeamObjectKindV1, TeamObjectViewV1};
use sqlx::Row;
use uuid::Uuid;

fn record_error(_: sqlx::Error) -> scorchkit_control::ControlErrorV1 {
    internal("review store unavailable")
}

fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| corrupt())
}

fn key(actor: &str, parent: u32, action: &Action) -> Result<String> {
    Ok(sha256_hex(&encode(&(actor, parent, action))?))
}

fn binding(review: &Review) -> Result<String> {
    review.run.identity().map_err(|_| corrupt())
}

fn run_id(project: Uuid, engagement: Uuid, name: &str, view: &TeamObjectViewV1) -> Result<String> {
    Ok(sha256_hex(&encode(&(SCHEMA, project, engagement, name, &view.object_id, view.created_at))?))
}

fn apply(review: &mut Review, action: &Action, observed: Option<&inventory::Count>) -> Result<()> {
    let step = match action {
        Action::Select { module } => Decision::Select(module),
        Action::Gap { reason } => Decision::Gap(reason),
        Action::Collect { revision } if revision != &review.run.task().target_id => {
            Decision::Gap("Input revision mismatch")
        }
        Action::Collect { .. } => observed
            .map_or(Decision::Gap("Input does not match the selected format"), |count| {
                Decision::Observed(&count.citation)
            }),
        Action::Evaluate { citation, .. } => Decision::Evaluate(citation.as_deref()),
        Action::Detour { reason } => Decision::Detour(reason),
        Action::Close { outcome, reason } => Decision::Close(*outcome, reason),
        Action::FollowUp { .. } if review.stage != Stage::Closed => return Ok(()),
        Action::Reopen { reason, identity, .. } => Decision::Reopen(identity, reason),
        _ => return Err(invalid()),
    };
    review.apply(step).map_err(|_| denied("step, purpose or evidence does not match the review"))
}

impl TeamSession {
    pub(super) async fn load_events(&self, name: &str) -> Result<Vec<Event>> {
        let rows = sqlx::query(
            "SELECT sequence, revision, accepted, artifact, document, digest, run_id
             FROM team_review_events WHERE name = $1 ORDER BY sequence LIMIT 129",
        )
        .bind(name)
        .fetch_all(&self.cell.pool)
        .await
        .map_err(record_error)?;
        let mut events = Vec::with_capacity(rows.len());
        let mut previous = String::new();
        let mut revision = 0;
        let mut artifact = None;
        for row in rows {
            let sealed: Vec<u8> = row.try_get("document").map_err(record_error)?;
            let bytes = self.cell.objects.unseal_review(&sealed).map_err(|_| corrupt())?;
            let event: Event = serde_json::from_slice(&bytes).map_err(|_| corrupt())?;
            let stored: String = row.try_get("digest").map_err(record_error)?;
            let input: String = row.try_get("artifact").map_err(record_error)?;
            if artifact.is_none() {
                artifact = Some(input.clone());
            }
            let accepted = event.denial.is_none();
            let next = revision + u32::from(accepted);
            if encode(&event)? != *bytes
                || sha256_hex(&bytes) != stored
                || event.previous != previous
                || event.schema != SCHEMA
                || event.name != name
                || row.try_get::<String, _>("run_id").map_err(record_error)? != event.run_id
                || event.project != self.principal.project_id
                || event.engagement != self.principal.engagement_id
                || event.parent != revision
                || event.revision != next
                || event.sequence as usize != events.len() + 1
                || event.at >= event.expires
                || event.expires <= UtcTimestamp::now()
                || row.try_get::<i32, _>("sequence").map_err(record_error)?.cast_unsigned()
                    != event.sequence
                || row.try_get::<i32, _>("revision").map_err(record_error)?.cast_unsigned() != next
                || row.try_get::<bool, _>("accepted").map_err(record_error)? != accepted
                || artifact.as_ref() != Some(&input)
                || event.action.is_some() != accepted
                || event.after == Stage::Closed && event.before == Some(Stage::Closed) && accepted
            {
                return Err(corrupt());
            }
            previous = stored;
            revision = next;
            events.push(event);
        }
        if let Some(event) = events.first() {
            let Some(Action::Open { artifact: source, .. }) = &event.action else {
                return Err(corrupt());
            };
            if Some(source) != artifact.as_ref() {
                return Err(corrupt());
            }
        }
        Ok(events)
    }

    async fn append(&self, event: &Event, artifact: &str) -> Result<()> {
        let bytes = encode(event)?;
        let expiry = time::OffsetDateTime::try_from(event.expires).map_err(|_| corrupt())?;
        let sealed = self
            .cell
            .objects
            .seal_review(&bytes, event.at, event.expires)
            .map_err(|_| internal("review sealing failed"))?;
        let inserted = sqlx::query(
            "INSERT INTO team_review_events
               (name, sequence, revision, accepted, artifact, digest, document, run_id)
             SELECT $1, $2, $3, $4, object_id, $6, $7, $9 FROM team_objects
             WHERE object_id=$5 AND expires_at=$8 AND expires_at>clock_timestamp()
             ON CONFLICT DO NOTHING",
        )
        .bind(&event.name)
        .bind(i32::try_from(event.sequence).map_err(|_| invalid())?)
        .bind(i32::try_from(event.revision).map_err(|_| invalid())?)
        .bind(event.denial.is_none())
        .bind(artifact)
        .bind(sha256_hex(&bytes))
        .bind(sealed)
        .bind(expiry)
        .bind(&event.run_id)
        .execute(&self.cell.pool)
        .await
        .map_err(record_error)?;
        if inserted.rows_affected() != 1 {
            return Err(conflict());
        }
        Ok(())
    }

    async fn input(
        &self,
        artifact: &str,
    ) -> Result<(TeamObjectViewV1, zeroize::Zeroizing<Vec<u8>>)> {
        let (view, bytes) = self.cell.objects.read(artifact).await.map_err(|_| missing())?;
        if bytes.len() > 1024 * 1024
            || !matches!(view.kind, TeamObjectKindV1::Report | TeamObjectKindV1::Evidence)
        {
            return Err(invalid());
        }
        Ok((view, bytes))
    }

    pub(super) async fn open_review(&self, request: &ReviewRequest) -> Result<ReviewResponse> {
        let Action::Open { objective, artifact, module, linked_run } = &request.action else {
            return Err(missing());
        };
        if request.revision.is_some() || request.run_id.is_some() {
            return Err(invalid());
        }
        if !self.permits(*module) {
            return Err(denied("review purpose requires a current grant"));
        }
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM team_review_events WHERE sequence=1")
                .fetch_one(&self.cell.pool)
                .await
                .map_err(record_error)?;
        if count.cast_unsigned() >= self.cell.objects.review_limit() {
            return Err(denied("review quota reached"));
        }
        if let Some(id) = linked_run {
            let parent: Option<String> = sqlx::query_scalar(
                "SELECT name FROM team_review_events WHERE sequence=1 AND run_id=$1",
            )
            .bind(id)
            .fetch_optional(&self.cell.pool)
            .await
            .map_err(record_error)?;
            let events = self.load_events(&parent.ok_or_else(missing)?).await?;
            self.replay(&events).await?;
            if !events.iter().any(|e| matches!(e.action, Some(Action::FollowUp { .. }))) {
                return Err(invalid());
            }
        }
        let (view, _) = self.input(artifact).await?;
        let project = self.principal.project_id;
        let engagement = self.principal.engagement_id;
        let id = run_id(project, engagement, &request.name, &view)?;
        let review = Review::open(id.clone(), engagement.to_string(), artifact, objective, *module)
            .map_err(|_| invalid())?;
        let actor = clean(&self.principal.subject)?;
        let event = Event {
            schema: SCHEMA.into(),
            name: request.name.clone(),
            project,
            engagement,
            run_id: id,
            at: UtcTimestamp::now(),
            expires: view.expires_at,
            sequence: 1,
            parent: 0,
            revision: 1,
            previous: String::new(),
            before: None,
            after: review.stage,
            request: key(&actor, 0, &request.action)?,
            actor,
            action: Some(request.action.clone()),
            observed: None,
            denial: None,
            binding: binding(&review)?,
        };
        self.append(&event, artifact).await?;
        ReviewResponse::new(request.name.clone(), review, vec![event], true)
    }

    async fn check_observation(&self, action: &Action) -> Result<()> {
        if let Action::Reopen { finding, scan, observation, identity, .. } = action {
            crate::storage::findings::review_observation(
                &self.cell.pool,
                self.principal.project_id,
                *finding,
                *scan,
                *observation,
                identity,
            )
            .await
            .map_err(|_| missing())?;
        }
        Ok(())
    }

    async fn replay(&self, events: &[Event]) -> Result<Review> {
        let start = events.first().ok_or_else(missing)?;
        let Some(Action::Open { artifact, objective, module, .. }) = &start.action else {
            return Err(corrupt());
        };
        let (view, _) = self.input(artifact).await?;
        let id = run_id(start.project, start.engagement, &start.name, &view)?;
        let mut review =
            Review::open(id.clone(), start.engagement.to_string(), artifact, objective, *module)
                .map_err(|_| corrupt())?;
        for event in events {
            if event.run_id != id
                || event.expires != view.expires_at
                || event.before != (event.sequence > 1).then_some(review.stage)
            {
                return Err(corrupt());
            }
            if let Some(action) = &event.action {
                let mut canonical = action.clone();
                canonical.normalize().map_err(|_| corrupt())?;
                if canonical != *action || event.request != key(&event.actor, event.parent, action)?
                {
                    return Err(corrupt());
                }
                self.check_observation(action).await?;
                if event.sequence > 1 {
                    apply(&mut review, action, event.observed.as_ref()).map_err(|_| corrupt())?;
                }
            }
            if event.after != review.stage || event.binding != binding(&review)? {
                return Err(corrupt());
            }
        }
        Ok(review)
    }

    pub(super) async fn resume_review(
        &self,
        request: &ReviewRequest,
        mut events: Vec<Event>,
    ) -> Result<ReviewResponse> {
        let first = events.first().ok_or_else(missing)?;
        if request.run_id.as_ref().is_some_and(|id| id != &first.run_id) {
            return Err(conflict());
        }
        let latest = events.last().ok_or_else(corrupt)?.revision;
        if matches!(request.action, Action::Show) {
            if let Some(revision) = request.revision {
                let end = events
                    .iter()
                    .position(|e| e.revision == revision && e.action.is_some())
                    .ok_or_else(missing)?;
                events.truncate(end + 1);
            }
            let review = self.replay(&events).await?;
            let writable =
                request.revision.is_none_or(|r| r == latest) && self.can_edit(review.module);
            return ReviewResponse::new(request.name.clone(), review, events, writable);
        }
        let mut review = self.replay(&events).await?;
        let actor = clean(&self.principal.subject)?;
        let opening = matches!(request.action, Action::Open { .. });
        if opening && (request.revision.is_some() || request.run_id.is_some()) {
            return Err(invalid());
        }
        if !opening && request.run_id.is_none() {
            return Err(conflict());
        }
        let parent = if opening { 0 } else { request.revision.ok_or_else(conflict)? };
        let key = key(&actor, parent, &request.action)?;
        if self.permits(review.module) {
            if let Some(index) = events.iter().position(|e| e.request == key && e.action.is_some())
            {
                events.truncate(index + 1);
                let snapshot = self.replay(&events).await?;
                return ReviewResponse::new(
                    request.name.clone(),
                    snapshot,
                    events,
                    parent + 1 == latest,
                );
            }
        }
        if opening || parent != latest {
            return Err(conflict());
        }
        let previous = events.last().ok_or_else(corrupt)?;
        if events.len() >= self.cell.objects.event_limit() {
            return Err(denied("review event limit reached"));
        }
        let mut event = Event {
            schema: SCHEMA.into(),
            name: first.name.clone(),
            project: first.project,
            engagement: first.engagement,
            run_id: first.run_id.clone(),
            actor,
            at: UtcTimestamp::now(),
            expires: first.expires,
            sequence: previous.sequence + 1,
            parent,
            revision: parent,
            previous: sha256_hex(&encode(previous)?),
            before: Some(review.stage),
            after: review.stage,
            request: key,
            action: None,
            observed: None,
            denial: None,
            binding: binding(&review)?,
        };
        if let Err(error) = self.attempt(&mut review, &request.action, &mut event).await {
            event.denial = Some(format!("{}: {}", request.action.label(), error.message));
            event.observed = None;
            // Reserve room for decisions. Every denial also has an independent audit record.
            if events.iter().filter(|row| row.denial.is_some()).count()
                < self.cell.objects.event_limit() / 4
            {
                self.append(&event, &review.run.task().target_id).await?;
            }
            return Err(error);
        }
        event.action = Some(request.action.clone());
        event.revision += 1;
        event.after = review.stage;
        event.binding = binding(&review)?;
        self.append(&event, &review.run.task().target_id).await?;
        events.push(event);
        ReviewResponse::new(request.name.clone(), review, events, true)
    }

    async fn attempt(&self, review: &mut Review, action: &Action, event: &mut Event) -> Result<()> {
        if !self.permits(review.module) {
            return Err(denied("current grant does not permit this review"));
        }
        if matches!(action, Action::Reopen { .. }) {
            if review.stage != Stage::Closed || review.outcome != Some(Outcome::Achieved) {
                return Err(invalid());
            }
            self.check_observation(action).await?;
        }
        if let Action::Collect { revision } = action {
            if review.stage != Stage::Collect {
                return Err(denied("select a module before collecting"));
            }
            if revision == &review.run.task().target_id {
                let (_, bytes) = self.input(revision).await?;
                event.observed = inventory::observe(review.module, &bytes);
            }
        }
        apply(review, action, event.observed.as_ref())
    }
}

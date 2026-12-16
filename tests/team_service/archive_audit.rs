//! Check attribution and paging over the team HTTP boundary on a restored review.

use reqwest::{Client, StatusCode};
use scorchkit::control_contract::{
    TeamAuditEventV1, TeamAuditOutcomeV1 as Outcome, TeamObjectViewV1,
};
use serde::Deserialize;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const REQUEST: &str = "x-scorchkit-request-id";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    request_id: Uuid,
    events: Vec<TeamAuditEventV1>,
}

async fn page(
    client: &Client,
    url: &str,
    admin: &str,
    after: u64,
    limit: u16,
) -> TestResult<Vec<TeamAuditEventV1>> {
    let id = Uuid::new_v4();
    let response = client
        .get(format!("{url}?after={after}&limit={limit}"))
        .bearer_auth(admin)
        .header(REQUEST, id.to_string())
        .send()
        .await?
        .error_for_status()?;
    let text = response.text().await?;
    assert!(!text.contains(admin));
    let page: Page = serde_json::from_str(&text)?;
    assert_eq!(page.request_id, id);
    assert!(page.events.len() <= usize::from(limit));
    let mut previous = after;
    for event in &page.events {
        assert!(event.sequence > previous);
        assert_eq!(event.cell_id, "alpha");
        previous = event.sequence;
    }
    Ok(page.events)
}

async fn malformed(client: &Client, url: &str, admin: &str) -> TestResult {
    let query = || client.get(url).bearer_auth(admin);
    for cursor in
        ["limit=0", "limit=201", "after=-1", "limit=2&limit=3", "after=1&after=2", "page=3"]
    {
        let result = client.get(format!("{url}?{cursor}")).bearer_auth(admin).send().await?;
        assert_eq!(result.status(), StatusCode::BAD_REQUEST, "{cursor}");
    }
    assert_eq!(query().body("unexpected").send().await?.status(), StatusCode::PAYLOAD_TOO_LARGE);
    for request in [
        query().header(REQUEST, "broken"),
        query().header(REQUEST, Uuid::nil().to_string()),
        query()
            .header(REQUEST, Uuid::new_v4().to_string())
            .header(REQUEST, Uuid::new_v4().to_string()),
    ] {
        assert_eq!(request.send().await?.status(), StatusCode::BAD_REQUEST);
    }
    Ok(())
}

pub async fn check(
    client: &Client,
    base: &str,
    reader: &str,
    admin: &str,
    view: &TeamObjectViewV1,
) -> TestResult {
    let audit = format!("{base}/audit");
    malformed(client, &audit, admin).await?;
    assert_eq!(
        client.get(&audit).bearer_auth(reader).send().await?.status(),
        StatusCode::FORBIDDEN
    );
    let rotate = |token: &str, id: Uuid| {
        client
            .post(format!("{base}/objects/{}/rotate", view.object_id))
            .bearer_auth(token)
            .header(REQUEST, id.to_string())
    };
    let denied = Uuid::new_v4();
    let accepted = Uuid::new_v4();
    assert_eq!(rotate(reader, denied).send().await?.status(), StatusCode::FORBIDDEN);
    // Already on the active key. Rotation must preserve both identity and expiration.
    let current: TeamObjectViewV1 =
        rotate(admin, accepted).send().await?.error_for_status()?.json().await?;
    assert_eq!(&current, view);
    let all = page(client, &audit, admin, 0, 200).await?;
    let rows: Vec<_> =
        all.iter().filter(|row| [denied, accepted].contains(&row.request_id)).collect();
    let [refused, intent, done] = rows.as_slice() else {
        return Err("missing terminal audit or duplicate intent".into());
    };
    assert!(rows.iter().all(|row| row.action == "object.rotate"));
    assert_eq!((refused.request_id, refused.outcome), (denied, Outcome::Denied));
    assert_eq!((intent.request_id, intent.outcome), (accepted, Outcome::Pending));
    assert_eq!((done.request_id, done.outcome), (accepted, Outcome::Succeeded));
    assert_eq!(intent.subject, done.subject);
    assert_ne!(refused.subject, done.subject);
    // Reading a page appends an audit entry of its own. Use the prior terminal event as
    // a fixed endpoint instead of following a moving tail.
    let next = page(client, &audit, admin, refused.sequence, 1).await?;
    assert_eq!(next.as_slice(), std::slice::from_ref(*intent));
    let terminal = page(client, &audit, admin, intent.sequence, 1).await?;
    assert_eq!(terminal.as_slice(), std::slice::from_ref(*done));
    Ok(())
}

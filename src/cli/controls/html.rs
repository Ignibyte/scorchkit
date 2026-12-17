//! Static, offline rendering of the same normalized document emitted as JSON.
use crate::controls::Report;
use crate::report::html::html_escape;
use serde_json::Value;
use std::fmt::{self, Write};

fn text(value: &Value) -> String {
    html_escape(value.as_str().unwrap_or("—"))
}

fn rows(value: &Value) -> impl Iterator<Item = (&String, &Value)> {
    value.as_object().into_iter().flatten()
}

fn count(value: &Value) -> usize {
    rows(value).count()
}

fn control_cards(out: &mut String, r: &Value) -> fmt::Result {
    out.push_str("<h2>Control decisions</h2><section class=grid>");
    for (id, v) in rows(&r["coverage"]) {
        let criterion = &r["plan"]["controls"][id];
        let class = match v.as_str() {
            Some("verified_pass") => "good",
            Some("reported_failure" | "conflict") => "alert",
            Some("excluded") => "",
            _ => "open",
        };
        write!(out,"<article class='{class}'><h3>{} <b>{}</b></h3><p>{}</p><small>Required evidence</small><p>{}</p>",html_escape(id),text(v),text(&criterion["expected"]),text(&criterion["proof"]))?;
        if let Some(reason) = criterion["exclude"].as_str() {
            write!(out, "<small>Excluded · {}</small>", html_escape(reason))?;
        }
        if let Some(gap) = r["session"]["outstanding"][id].as_str() {
            write!(out, "<small>Open · {}</small>", html_escape(gap))?;
        }
        out.push_str("</article>");
    }
    out.push_str("</section>");
    Ok(())
}

fn inputs(out: &mut String, r: &Value) -> fmt::Result {
    let summary = &r["observations"];
    write!(
        out,
        "<h2>Evidence sources</h2><p>Distinct cited artifacts · {}<br>Opinions · {}<br>Verified controls · {}</p>\
         <small>Several opinions can reference the same artifact. Only formal evidence can satisfy a control.</small>",
        summary["distinct_artifacts"], summary["opinions"], summary["verified_controls"]
    )?;
    out.push_str("<h2>Retained inputs</h2><section>");
    if count(&r["inputs"]["records"]) == 0 {
        out.push_str("<p>No input descriptors supplied.</p>");
    }
    for (hash, item) in rows(&r["inputs"]["records"]) {
        let row = &r["counts"][hash];
        let replacement = &r["replacements"][hash];
        write!(
            out,
            "<article id='input-{}'><small>{} · {}</small>",
            html_escape(hash),
            text(&item["kind"]),
            text(&item["reason"])
        )?;
        if let Some(step) = r["workflow"]["inventory"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["artifact"] == hash.as_str())
        {
            write!(out, "<p>Inventory · {}</p>", text(&step["state"]))?;
        }
        if let Some(n) = row["packages"].as_u64() {
            write!(out,"<h3>{} <b>{n} recorded entries</b></h3><small>Inventory citation</small><code>{}</code>",text(&row["label"]),text(&row["citation"]))?;
        }
        write!(out, "<small>Artifact digest</small><code>{}</code>", html_escape(hash))?;
        for (field, anchor) in
            [("checks", "checks"), ("opinions", "notes"), ("superseded", "notes")]
        {
            for citation in summary["by_artifact"][hash][field].as_array().into_iter().flatten() {
                let id = text(citation);
                write!(
                    out,
                    "<p>Cited in {field} · <a href='#{anchor}-{id}'><code>{id}</code></a></p>"
                )?;
            }
        }
        if !replacement.is_null() {
            let current = text(&replacement["current"]);
            write!(
                out,
                "<p>Replaced by <a href='#input-{current}'><code>{current}</code></a></p>"
            )?;
            for field in ["checks", "notes"] {
                for link in replacement[field].as_array().into_iter().flatten() {
                    let id = text(link);
                    write!(
                        out,
                        "<p>Affected {field} · <a href='#{field}-{id}'><code>{id}</code></a></p>"
                    )?;
                }
            }
        }
        out.push_str("</article>");
    }
    out.push_str("</section>");
    Ok(())
}

fn panel(out: &mut String, r: &Value) -> fmt::Result {
    let panel = &r["panel"];
    if panel.is_null() {
        return Ok(());
    }
    let progress = &r["handoff"];
    out.push_str("<h2>Specialist round</h2><p>Model opinions are advisory. Author IDs are supplied by the host.</p>");
    let source = &progress["source_records"];
    if source.is_object() {
        write!(
            out,
            "<p>Saved source records · {} of {}<br>Accepted source records · {}</p>",
            source["received"], source["expected"], source["accepted"]
        )?;
    } else {
        out.push_str("<p>Saved source records · no export supplied</p>");
    }
    write!(out, "<p>Current replies · {} of {}<br>Superseded · {}<br>Verified controls · {}</p><section class=grid>",
        progress["returned"], progress["assigned"], progress["superseded"], progress["verified_controls"])?;
    for (control, row) in rows(&panel["assignments"]) {
        write!(
            out,
            "<article><h3>{}</h3><code>{}</code><p><a href='#input-{}'>Assigned evidence</a></p>",
            html_escape(control),
            text(&row["skill"]),
            text(&row["evidence"])
        )?;
        if let Some(id) = row["note_id"].as_str() {
            write!(
                out,
                "<a href='#notes-{}'>Opinion · {}</a>",
                html_escape(id),
                text(&r["commentary"]["notes"][id]["opinion"])
            )?;
        } else {
            write!(
                out,
                "<b>Awaiting opinion</b><p>Outstanding · {} · {}</p>",
                html_escape(control),
                text(&progress["outstanding"][control])
            )?;
        }
        out.push_str("</article>");
    }
    out.push_str("</section>");
    for (id, change) in rows(&panel["history"]) {
        let note = &r["commentary"]["superseded"][id];
        write!(out, "<article id='notes-{}'><h3>Superseded · {} · {}</h3><p>{}</p><small>Prior reviewer</small><code>{}</code>\
        <a href='#input-{}'>Original evidence</a><p>Reassigned · {}</p><small>Original assignment</small><code>{}</code>\
        <small>Replacement assignment</small><code>{}</code></article>",
          html_escape(id), text(&change["control"]), text(&note["opinion"]), text(&note["rationale"]), text(&note["author_sha256"]),
          text(&note["evidence"]), text(&change["reason"]), text(&change["assignment"]), text(&change["successor"]))?;
    }
    let closing = &panel["closing"];
    out.push_str("<article><h3>Closing reviewer</h3>");
    if closing.is_null() {
        out.push_str("<p>Waiting for all specialist replies.</p>");
    } else if closing["response"].is_null() {
        out.push_str("<p>Ready for a separate closing opinion.</p>");
    } else {
        write!(out, "<p>{}</p>", text(&closing["response"]["summary"]))?;
    }
    out.push_str("</article>");
    Ok(())
}

fn results(out: &mut String, r: &Value) -> fmt::Result {
    if count(&r["plan"]["approved_producers"]) > 0 {
        out.push_str("<h2>Evidence producers</h2><section>");
        for (key, producer) in rows(&r["plan"]["approved_producers"]) {
            let id = html_escape(key);
            write!(out, "<article id='producer-{id}'><h3>Producer</h3><code>{id}</code>")?;
            if let Some(affected) = r["revoked_producers"][key].as_array() {
                write!(out, "<b>Revoked · affected records {}</b>", affected.len())?;
            }
            for field in ["identity_sha256", "executable_sha256", "rules_sha256"] {
                write!(out, "<small>{field}</small><code>{}</code>", text(&producer[field]))?;
            }
            out.push_str("</article>");
        }
        out.push_str("</section>");
    }
    if count(&r["checks"]) > 0 {
        out.push_str("<h2>Recorded checks</h2><section>");
        for (id, check) in rows(&r["checks"]) {
            let claim = &check["claim"];
            write!(
                out,
                "<article id='checks-{}'><h3>{} · {}</h3><code>{}</code>",
                html_escape(id),
                text(&claim["control"]),
                text(&check["decision"]),
                html_escape(id)
            )?;
            if let Some(producer) = claim["producer_id"].as_str() {
                let key = html_escape(producer);
                write!(out, "<a href='#producer-{key}'>Producer · <code>{key}</code></a>")?;
                if !r["revoked_producers"][producer].is_null() {
                    out.push_str("<b>Revoked producer · historical check only</b>");
                }
            }
            for field in ["evidence", "inventory"] {
                if let Some(hash) = claim[field].as_str() {
                    write!(out, "<p>Source {field} · <code>{}</code></p>", html_escape(hash))?;
                }
            }
            for row in claim["cases"].as_array().into_iter().flatten() {
                write!(out, "<b>{} · {}</b>", text(&row["case"]), text(&row["result"]))?;
            }
            for gap in check["missing"].as_array().into_iter().flatten() {
                write!(out, "<b>Missing · {}</b>", text(gap))?;
            }
            out.push_str("</article>");
        }
        out.push_str("</section>");
    }
    if count(&r["commentary"]["notes"]) > 0 {
        out.push_str("<h2>Reviewer opinions</h2><section>");
        for (id, note) in rows(&r["commentary"]["notes"]) {
            write!(out,"<article id='notes-{}'><small>{} · {} · {}</small><h3>{} · {}</h3><p>{}</p><code>{}</code></article>",
              html_escape(id),text(&note["origin"]),text(&note["role"]),text(&note["control"]),text(&note["opinion"]),html_escape(id),text(&note["rationale"]),text(&note["evidence"]))?;
        }
        out.push_str("</section>");
    }
    Ok(())
}

fn changes(out: &mut String, r: &Value) -> fmt::Result {
    let review = &r["remediation"];
    if review.is_null() {
        return Ok(());
    }
    write!(out, "<h2>Saved findings · {}</h2><section>", count(&review["cases"]))?;
    if count(&review["cases"]) == 0 {
        out.push_str("<p>Empty export. Assessment coverage remains unknown.</p>");
    }
    for (id, state) in rows(&review["decisions"]) {
        let case = &review["cases"][id];
        write!(
            out,
            "<article><h3>{}</h3><small>Provider state · {}</small><code>{}</code>",
            text(state),
            text(&case["observation"]["source_status"]),
            html_escape(id)
        )?;
        if case["fix_revision"].is_string() {
            write!(out, "<p>Change · <code>{}</code></p>", text(&case["fix_revision"]))?;
        }
        let repair = &review["repairs"][id];
        if let Some(parts) = repair["outcomes"].as_object() {
            let scope = &repair["scope"];
            write!(
                out,
                "<p>Repair · {}</p><code>{}</code><small>Original report</small><code>{}</code>\
                        <p>Parts checked · {} of {}<br>Independently confirmed · {}</p>",
                text(&scope["fixed_at"]),
                text(&scope["revision"]),
                text(&scope["original_report_sha256"]),
                repair["checked"],
                parts.len(),
                repair["confirmed"]
            )?;
            for (part, outcome) in parts {
                write!(out, "<p>{} · {}</p>", html_escape(part), text(outcome))?;
            }
        }
        for row in review["history"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["claim"]["case_id"] == id.as_str())
        {
            let test = &row["claim"]["retest"];
            if test.is_object() {
                write!(
                    out,
                    "<small>Retest · {} · {}</small>",
                    text(&test["part"]),
                    text(&test["checked_at"])
                )?;
            }
            write!(
                out,
                "<p>{} · {}<br><code>{}</code></p>",
                text(&row["claim"]["result"]),
                text(&row["disposition"]),
                text(&row["claim"]["evidence_sha256"])
            )?;
        }
        out.push_str("</article>");
    }
    out.push_str("</section>");
    Ok(())
}

fn context(out: &mut String, r: &Value) -> fmt::Result {
    let advisory = &r["advisory_context"];
    if !advisory.is_null() {
        write!(out, "<h2>Local advisory context</h2><p>As of {} · review priority only. Severity, applicability and fix decisions stay unchanged.</p><section>", text(&advisory["as_of"]))?;
        for edition in advisory["snapshots"].as_array().into_iter().flatten() {
            write!(out, "<article><h3>{}</h3><p>Published {}<br>Valid until {}</p><code>{}</code></article>",
                text(&edition["source"]),text(&edition["published_at"]),text(&edition["valid_until"]),text(&edition["snapshot_sha256"]))?;
        }
        for (id, row) in rows(&advisory["by_case"]) {
            write!(
                out,
                "<article><small>Saved case</small><code>{}</code><h3>Priority · {}</h3><p>{}</p>",
                html_escape(id),
                text(&row["priority"]),
                text(&row["reason"])
            )?;
            if row["previous"].is_string() {
                write!(out, "<p>Previous priority · {}</p>", text(&row["previous"]))?;
            }
            write!(
                out,
                "<small>Package match</small><code>{}</code></article>",
                text(&row["match_sha256"])
            )?;
        }
        out.push_str("</section>");
    }
    let dry = &r["retention"];
    if !dry.is_null() {
        write!(out,"<h2>Retention dry run</h2><article><h3>{}</h3><p>Inventory · {} of {} expected artifacts</p><p>Deletion is never authorized by this report.</p>",text(&dry["state"]),dry["received"],dry["expected"])?;
        for reason in dry["reasons"].as_array().into_iter().flatten() {
            write!(out, "<p>Hold · {}</p>", text(reason))?;
        }
        out.push_str("</article>");
    }
    Ok(())
}

pub(super) fn render(report: &Report) -> Result<Vec<u8>, fmt::Error> {
    let r = serde_json::to_value(report).map_err(|_| fmt::Error)?;
    let plan = &r["plan"];
    let label = if plan["fixture"] == true { "Synthetic fixture" } else { "Private local review" };
    let session = &r["session"];
    let mut out = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none';form-action 'none'"><title>ScorchKit · Control review</title><style>{}</style></head><body><main><header><small>ScorchKit / {label}</small><h1>{}</h1><code>{}</code><p>Session · {} &nbsp; / &nbsp; {} open controls &nbsp; / &nbsp; {} open cases</p></header>"#,
        include_str!("style.css"),
        text(&plan["project"]),
        text(&plan["revision"]),
        text(&session["state"]),
        count(&session["outstanding"]),
        session["open_cases"].as_u64().unwrap_or_default()
    );
    for id in session["disputed"].as_array().into_iter().flatten() {
        write!(out, "<p>Unresolved disagreement · {}</p>", text(id))?;
    }
    let workflow = &r["workflow"];
    write!(out,"<h2>Review workflow</h2><article><h3>{}</h3><p>Next review action · {}</p><p>Daybreak history · {}</p><small>History and package counts cannot verify a control.</small></article>",text(&workflow["decision"]),text(&workflow["next"]),text(&workflow["history"]))?;
    panel(&mut out, &r)?;
    control_cards(&mut out, &r)?;
    inputs(&mut out, &r)?;
    results(&mut out, &r)?;
    changes(&mut out, &r)?;
    context(&mut out, &r)?;
    let record = serde_json::to_string(&r).map_err(|_| fmt::Error)?;
    write!(out,"<details><summary>Complete review record · JSON</summary><pre id='record'>{}</pre></details><footer>Inventory counts and supplied findings do not certify a release.<br>Plan · <code>{}</code><br>Snapshot · <code>{}</code></footer></main></body></html>",html_escape(&record),text(&r["plan_id"]),text(&session["revision"]))?;
    Ok(out.into_bytes())
}

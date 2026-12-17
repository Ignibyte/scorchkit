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

fn results(out: &mut String, r: &Value) -> fmt::Result {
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
        for row in review["history"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["claim"]["case_id"] == id.as_str())
        {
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
    control_cards(&mut out, &r)?;
    inputs(&mut out, &r)?;
    results(&mut out, &r)?;
    changes(&mut out, &r)?;
    let record = serde_json::to_string(&r).map_err(|_| fmt::Error)?;
    write!(out,"<details><summary>Complete review record · JSON</summary><pre id='record'>{}</pre></details><footer>Inventory counts and supplied findings do not certify a release.<br>Plan · <code>{}</code><br>Snapshot · <code>{}</code></footer></main></body></html>",html_escape(&record),text(&r["plan_id"]),text(&session["revision"]))?;
    Ok(out.into_bytes())
}

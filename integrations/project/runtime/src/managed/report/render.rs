//! Present a fixed projection. JSON, text and HTML share every decision.
use super::{json, Rule, Value};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(super) enum Format {
    Json,
    Terminal,
    Html,
}
impl Format {
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Terminal => "terminal",
            Self::Html => "html",
        }
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "unknown".into(),
        Value::String(s) if s.is_empty() => "none".into(),
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}

const START: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ScorchKit review</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f5f5;color:#162e36;font:1rem/1.5 system-ui,sans-serif}
main{max-width:64rem;margin:auto;padding:clamp(.8rem,4vw,3rem);overflow-wrap:anywhere}
header{border-top:.38rem solid #096556;padding-block:1.5rem}
h1,h2,p,dl,dd{margin:0}h1{font-size:clamp(1.6rem,5vw,2.5rem);line-height:1.2;margin:.5rem 0}
small,h2{letter-spacing:.08em;text-transform:uppercase;color:#095a50;font-weight:750}
h2{font-size:.9rem;margin:1.8rem 0 .5rem}dl{border:1px solid #a1b0b2;border-radius:.5rem;background:white;margin:.5rem 0;padding:.7rem 1rem}
dl>div{display:grid;grid-template-columns:minmax(9em,26%) minmax(0,1fr);gap:.5em;padding:.42rem 0}
dl>div+div{border-top:1px solid #d7e1e2}dt{color:#425a63}dd{font-family:ui-monospace,monospace;white-space:pre-wrap}
@media(max-width:36rem){dl>div{display:block}dt{font-size:.88rem;font-weight:600}}
@media(forced-colors:active){header,dl,dl>div+div{border-color:CanvasText}}
</style></head><body><main><header><small>ScorchKit / Read only</small>"#;

fn section(out: &mut String, name: &str, records: &Value, html: bool) {
    let title = name.replace('_', " ");
    if html {
        out.push_str(&format!("<section><h2>{}</h2>", escape(&title)));
    } else {
        out.push_str(&format!("{}\n", title.to_uppercase()));
    }
    let rows =
        records.as_array().map(Vec::as_slice).unwrap_or_else(|| std::slice::from_ref(records));
    if rows.is_empty() {
        out.push_str(if html { "<p>None</p>" } else { "None\n" });
    }
    for (index, row) in rows.iter().enumerate() {
        if html {
            out.push_str("<dl>");
        } else if rows.len() > 1 {
            out.push_str(&format!("Record {}\n", index + 1));
        }
        let mut line = |key: &str, value: &Value| {
            let key = key.replace('_', " ");
            let text = scalar(value);
            if html {
                out.push_str(&format!(
                    "<div><dt>{}</dt><dd>{}</dd></div>",
                    escape(&key),
                    escape(&text)
                ));
            } else {
                out.push_str(&format!("{key}    {text}\n"));
            }
        };
        if let Some(fields) = row.as_object() {
            for (name, v) in fields {
                line(name, v);
            }
        } else {
            line("revision", row);
        }
        if html {
            out.push_str("</dl>");
        }
    }
    if html {
        out.push_str("</section>");
    }
}

pub(super) fn display(doc: &Value, format: Format) -> Rule<String> {
    let shared = doc["schema"] == "scorchkit.excerpt/v1";
    let html = matches!(format, Format::Html);
    let mut out = String::new();
    if matches!(format, Format::Json) {
        out = serde_json::to_string_pretty(doc).map_err(|_| "invalid_report")?;
        out.push('\n');
    } else {
        let title = if shared { "Review excerpt" } else { "Private review" };
        if html {
            out.push_str(START);
            out.push_str(&format!(
                "<h1>{title}</h1><p>This summary grants no release approval.</p></header>"
            ));
        } else if shared {
            let source = doc["summary"]["source"].as_str().ok_or("invalid_report")?;
            out.push_str(&format!("SCORCHKIT    {source}    current    READ ONLY\n"));
        } else {
            out.push_str("SCORCHKIT    PRIVATE REVIEW    READ ONLY\n");
        }
        for name in [
            "summary",
            "release",
            "baseline",
            "comparison",
            "questions",
            "requirements",
            "opinions",
            "panel",
            "exceptions",
            "events",
            "revisions",
        ] {
            if let Some(records) = doc.get(name) {
                section(&mut out, name, records, html);
            }
        }
        out.push_str(if html {
            "</main></body></html>\n"
        } else {
            "This summary grants no release approval.\n"
        });
    }
    let limit = if shared { 8192 } else { 524288 };
    if out.len() > limit {
        return Err("report_limit");
    }
    Ok(out)
}

pub(super) fn all(doc: &Value) -> Rule<Value> {
    Ok(json!({"json":display(doc,Format::Json)?,"terminal":display(doc,Format::Terminal)?,
        "html":display(doc,Format::Html)?}))
}

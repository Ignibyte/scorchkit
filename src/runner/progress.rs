use std::time::Duration;

use indicatif::{ProgressBar, ProgressStyle};

use crate::report::terminal::escape_terminal_text;

/// Return whether human progress should be rendered for this invocation.
#[must_use]
pub(crate) const fn is_visible(quiet: bool) -> bool {
    !quiet
}

/// Return whether a count-backed status has visible items to render.
#[must_use]
pub(crate) const fn has_visible_items(item_count: usize, quiet: bool) -> bool {
    item_count > 0 && is_visible(quiet)
}

/// Return whether an empty-state message should be rendered.
#[must_use]
pub(crate) const fn has_no_visible_items(item_count: usize, quiet: bool) -> bool {
    item_count == 0 && is_visible(quiet)
}

/// Create a spinner for a running module.
#[must_use]
pub fn module_spinner(module_name: &str) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    let style = ProgressStyle::with_template("{spinner:.cyan} {msg}")
        .unwrap_or_else(|_| ProgressStyle::default_spinner());
    pb.set_style(style);
    pb.set_message(format!("Running {}...", escape_terminal_text(module_name)));
    pb.enable_steady_tick(Duration::from_millis(100));
    pb
}

/// Finish a spinner with a success message.
pub fn finish_success(pb: &ProgressBar, module_name: &str, finding_count: usize) {
    let module_name = escape_terminal_text(module_name);
    if finding_count == 0 {
        pb.finish_with_message(format!("{module_name} - no issues found"));
    } else {
        pb.finish_with_message(format!(
            "{module_name} - {finding_count} finding{}",
            if finding_count == 1 { "" } else { "s" }
        ));
    }
}

/// Finish a spinner with an error message.
pub fn finish_error(pb: &ProgressBar, module_name: &str, error: &str) {
    pb.finish_with_message(format!(
        "{} - ERROR: {}",
        escape_terminal_text(module_name),
        escape_terminal_text(error)
    ));
}

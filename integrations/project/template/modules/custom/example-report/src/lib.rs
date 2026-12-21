//! Example report. The citation is attached by the runtime.
fn summary(packages: u32) -> String {
    format!("Inventory contains {packages} package entries.")
}

scorchkit_report_sdk::report!(summary);

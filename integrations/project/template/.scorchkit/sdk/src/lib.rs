//! ScorchKit report ABI v1. The host supplies only a verified package count.
//! The host discards the entire instance after reading one UTF-8 result.

/// Export a function from a package count to a report of at most 4096 bytes.
#[macro_export]
macro_rules! report {
    ($formatter:path) => {
        #[no_mangle]
        pub extern "C" fn scorchkit_report_v1(packages: u32) -> u64 {
            let text: String = $formatter(packages);
            let bytes = text.into_bytes().leak();
            ((bytes.as_ptr() as u64) << 32) | bytes.len() as u64
        }
    };
}

use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // The unoptimized async CLI can exhaust the default main-thread stack
    // before it parses --version. Reserve address space only for this binary.
    let reserve = 16 * 1024 * 1024;
    match env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => println!("cargo:rustc-link-arg-bin=scorchkit=/STACK:{reserve}"),
        Ok("gnu") => println!("cargo:rustc-link-arg-bin=scorchkit=-Wl,--stack,{reserve}"),
        _ => {}
    }
}

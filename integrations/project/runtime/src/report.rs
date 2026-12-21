//! Pure text formatting only. No host imports, ambient I/O or mutable report state.
use super::Result;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimitsBuilder};

pub(super) fn render(bytes: &[u8], packages: i32) -> Result<String> {
    if bytes.len() > 262_144 || !bytes.starts_with(b"\0asm") {
        return Err("invalid module size or header".into());
    }
    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, bytes)?;
    if module.imports().next().is_some() {
        return Err("imports are unavailable".into());
    }
    let limits = StoreLimitsBuilder::new()
        .memory_size(4 << 20)
        .memories(1)
        .table_elements(256)
        .tables(1)
        .instances(1)
        .build();
    let mut store = Store::new(&engine, limits);
    store.limiter(|limits| limits);
    store.set_fuel(500_000)?;
    let instance = Linker::new(&engine).instantiate_and_start(&mut store, &module)?;
    let render = instance.get_typed_func::<i32, i64>(&store, "scorchkit_report_v1")?;
    let result = render.call(&mut store, packages)?.cast_unsigned();
    let length = usize::try_from(result & 0xffff_ffff)?;
    if !(1..=4096).contains(&length) {
        return Err("invalid report length".into());
    }
    let offset = usize::try_from(result >> 32)?;
    let memory = instance.get_memory(&store, "memory").ok_or("missing report memory")?;
    let mut output = vec![0; length];
    memory.read(&store, offset, &mut output)?;
    let text = String::from_utf8(output)?;
    if text.chars().any(|c| c.is_control() && c != '\n') {
        return Err("non-printable report".into());
    }
    Ok(text)
}

# Make a report module

Copy the example and edit its formatter.

```sh
cp -R modules/custom/example-report modules/custom/my-summary
```

Change the Rust function in `modules/custom/my-summary/src/lib.rs` and
the text under `tests/expected.txt`. Keep the crate manifest, SDK pin,
lockfile, module contract and export intact. The standalone SDK in
`.scorchkit/sdk/` exports a WebAssembly function for a single unsigned
package count. It returns up to 4096 printable UTF-8 bytes, including
line breaks. No imports, filesystem, subprocess or network are available
to the formatter. Code and fixture limits are 64 KiB and 1 MiB respectively.

```sh
scorchkit-project test-report my-summary
scorchkit-project report my-summary
```

The first command compiles in Docker and tests a separate CycloneDX fixture.
The second formats the latest retained observation and appends its citation
under `reports/exports/`. Treat generated text as untrusted commentary.
The compiler has a frozen dependency set. It never rebuilds core. The
`sk-report-builder` OMP role or another editor can make the same edits.

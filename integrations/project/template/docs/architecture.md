# Application layout

The project runs the prebuilt Linux ARM64 or AMD64 ScorchKit review
executable selected by your installation. The kit supplies all three
images. Docker loads missing images locally and verifies their identities.
The project uses a separate offline compiler for report changes.
The Rust ledger accepts passive inventory bytes over a local stream.
The database records counts, artifact hashes, citations and optional
source revisions. The runtime discards the source bytes after parsing.
Keep the originals independently if you need to reproduce a count.
A local count cannot prove a deployment, vulnerability or sign-off.

The engine and PostgreSQL share a private Unix socket. Neither service
has a published port or an external network. The CLI assigns a unique
Compose name once per project. A separate short-lived compiler receives
only selected module source and SDK files. No tool mounts the Docker
socket into a container or binds the whole project into the engine.

The project cache in `.local/` contains local identity, status, the most
recent compiled modules and command events. Keep it private. Project
volumes store formal records. Native OMP owns chat history under its
own account. Keep operator handoffs in `workspace/`.

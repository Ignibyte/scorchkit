# ScorchKit tickets

This directory is the canonical ticket store.

**Next ticket number:** `120`

## Open queue

| Ticket | Title | Type | Status |
|---|---|---|---|
<!-- OPEN-TICKETS -->

## Status vocabulary

`open` · `in-progress` · `blocked` · `done` · `won't-fix` · `abandoned`

Use `bash bin/pipeline.sh status` to find active work. After validation and
completion updates, `bash bin/pipeline.sh pass complete` closes the ticket
and archives its spec and notes. Leave the queue and file moves to the script.
Follow the [delivery steps](../../guide/development.md#documentation-and-completion)
to verify the archived worktree.

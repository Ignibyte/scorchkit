# Display a review in two tmux windows

The **Manager** and **Reader** windows show the same approved facts,
interpretations and usage. The operator chooses which window to visit.
Both panes are empty of programs. Neither pane can start a model, take
a prompt or act on the text. You can read the report with no OMP or
Codex session running.

## Open a fictional review

Use a foreground terminal on Apple silicon, Python 3.9 or newer, jq
and a trusted tmux installation. The local rehearsal used tmux 3.8.
Use the repository root and a trusted build. Cargo may download
dependencies on first use.

**Keep the outer terminal private.** It contains the preview and can
reappear on detach or interruption. Share only the approved pane. Stop
sharing before detaching. Clearing a pane and its tmux history leaves the
outer terminal's scrollback and any recordings under your control.

1. Verify your local tmux installation independently. The command below
   prints the resolved file and its SHA-256 for comparison with your
   approved copy. Enter that approved digest at `read`. Never use a digest
   supplied by the document being viewed.

   ```sh
   TMUX_BIN=$(realpath "$(command -v tmux)")
   shasum -a 256 "$TMUX_BIN"
   read -r TMUX_PIN
   ```

2. Build the CLI. Preview the [two-case example](../../tests/fixtures/controls/status-panel.json)
   privately. In the same shell, read the proposed view, check the
   recipients and confirm permission for **both** windows. Enter the
   approval ID from the last line only after that review.

   ```sh
   cargo build --locked --bin scorchkit
   SK="${CARGO_TARGET_DIR:-target}/debug/scorchkit"
   DOC=tests/fixtures/controls/status-panel.json
   PREVIEW=$("$SK" review-status --fixture --preview < "$DOC")
   printf '%s\n' "$PREVIEW" | jq -r '.view, .screen, .approval_id'
   SCREEN=$(printf '%s\n' "$PREVIEW" | jq -er .screen_sha256)
   read -rs APPROVED
   printf '\n'
   ```

3. Pipe only the approved terminal output into the viewer. Keep the
   preview, source record and private comparison values off the display.

   ```sh
   "$SK" review-status --fixture --approve "$APPROVED" --output terminal < "$DOC" |
     python3 -I integrations/status/view.py --tmux "$TMUX_BIN" \
       --tmux-sha256 "$TMUX_PIN" --screen-sha256 "$SCREEN"
   ```

4. Type `show manager`. Expect **2 open cases, 4 specialist replies,
   0 verified controls**. The closing opinion has returned. The original
   decision is `awaiting_evidence`. The example starts with both separate
   readings absent. A window name identifies the view, independently of
   whether that reader replied.
5. Press **Ctrl-b**, release both keys, then press **d**. The viewer
   clears both panes and scrollback. Recheck whether this exact screen
   can still be shared with both audiences. Type `show reader` only if it
   can. The footer names the selected window. The status and usage are
   unchanged. Detach again and press **Enter** to close the server.

## When the source or permission changes

| Situation | Operator action |
|---|---|
| The latest snapshot has changed | Close this viewer. Preview the original record with the new trusted `--current` reference and repeat that option when approving. Expect `historical`. Approve the new record separately. |
| Permission has changed | Detach immediately and press Enter. Withhold both current and historical copies. An approved digest cannot check current consent. |
| A reader is unavailable | Keep its last observation on the original snapshot. A missing reply stays absent. Do not infer a reply from the window. |
| A window was removed | The viewer reports it as unavailable on its next check at detach or reattachment. The surviving footer identifies the lost window and marks previous readings as historical. Reconfirm only if the surviving view still has permission. A missing last window ends the session. |
| The display is too small | Enlarge the foreground terminal to the reported size and reopen after checking permission. |
| tmux is unavailable | Use the [offline CLI](review-status.md). Review the original material privately with `review-controls`. |

The viewer retains one immutable screen in memory for up to five
minutes. It cannot discover a new revision or revoke copies already
seen. Reopening a changed or historical summary requires a fresh
decision, even if its visible counts are identical. A later interpretation
belongs with the snapshot on which it was made.

## Check the workflow offline

With a local CLI build and the same shell variables, run the public
rehearsal. It uses three kinds of source, two real read-only client
attachments per view and disposable private sockets. It also checks
missing windows, a policy denial, disagreement, usage, withdrawal,
interruption and replay after display failure. The same program also
replays the [four recorded observations](reader-comparison.md) on the
tested version and compares the complete original control reports.

```sh
python3 -I integrations/status/test.py "$SK"
```

The [local display boundary](../../SECURITY.md#read-only-tmux-status)
describes trusted inputs and cleanup. The [acceptance checks](../planning/REVIEW-ACCEPTANCE.md#acceptance-cases)
distinguish the display test from observed answers by live readers.

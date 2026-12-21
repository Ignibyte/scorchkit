# First start

If you already use OMP, keep your current model. Otherwise choose an
account with `omp setup` outside this folder first. See
[provider choice](configuration.md#provider-choice) for custom models.
Then run these commands from this folder.

```sh
scorchkit-project up
scorchkit-project doctor
omp
```

Use a native OMP installation with a configured account. Approve only
project files you trust. In OMP, ask for the project name, supported
inputs and open questions. The initial inventory is empty. Quit OMP and
try a two-component local fixture.

```sh
scorchkit-project observe --format cyclone_dx modules/custom/example-report/fixtures/inventory.json
scorchkit-project status
scorchkit-project test-report example-report
scorchkit-project report example-report
omp
```

Ask “What was the latest count? What does it establish?” Compare the
answer with the citation in the status output. When the services are
already running, just return to this folder and run `omp`. After a
shutdown, run `scorchkit-project up` to resume. You can stop the
containers with `scorchkit-project down`.

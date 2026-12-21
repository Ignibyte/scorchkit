# Your ScorchKit project

Start with `scorchkit-project up`, then type `omp` in this folder.
Ask “What project is this and where did we leave off?” The account and
model are configured in native OMP. Review the project instructions
and extensions before trusting a newly received folder.

## Choose a model

If you already use OMP, keep the model you prefer. For a first connection,
run `omp setup` outside this project. The manager needs tool calling to
delegate work. Use `/model` in OMP to switch models.

Follow the [provider setup guide](.agents/skills/scorchkit-model-setup/SKILL.md)
or the [optional Blackfrost example](.agents/skills/scorchkit-model-setup/references/blackfrost.md).
Run `omp render-system --tool task` to list registered roles locally.
Verifying delegation requires a live tool call. Check the selected provider
before prompting because the manager receives cached project metadata.

## Try the local inventory

Try a local example with `scorchkit-project observe --format cyclone_dx modules/custom/example-report/fixtures/inventory.json`.
Run `scorchkit-project report example-report` to export your first report.
The [guide](docs/index.md) covers storage, reviewer roles, modules,
upgrades and recovery. Use `scorchkit-project down` to stop the services
and retain their volumes.

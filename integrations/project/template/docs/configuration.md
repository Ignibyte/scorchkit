# Configuration and updates

## Provider choice

Choose a model in OMP with `/model`. Keep the project roles unpinned so
OMP can use the selected model or your own explicit routing preferences.
Your manager needs tool calling for delegation. For help connecting your
first provider, see the [setup skill](../.agents/skills/scorchkit-model-setup/SKILL.md).
For a custom provider example, see the
[optional Blackfrost example](../.agents/skills/scorchkit-model-setup/references/blackfrost.md).
Changing models never requires rebuilding the service.

Review `scorchkit.toml`, `config/` and the latest handoff. The files under
`config/` describe operator preferences and do not grant permissions or
configure a provider. The active account and model come from ordinary OMP.
Select the manager in OMP. Keep provider keys, billing information and
private transcripts outside the project. Never commit `.local/` or exports.

## File ownership

The setup skill is a project-owned starter. An upgrade adds it only when
its folder is absent. If you already have a skill with that name, keep
your own instructions. The original 1.0 model suggestions are removed only
if the file is unchanged. Custom preferences are preserved. The provider
example is optional. Only your OMP
profile configures authentication or model routing.

The CLI checks the managed files against its installed release. These include
Compose, the SDK, the root agent instructions, the bundled review roles and skills,
the OMP adapter and the guides. Add your own uniquely named skills and
roles next to the shipped ones. Use `workspace/` to extend the handoff.
Treat new extensions as executable software and review them before opening OMP.

Before an update, back up observations and save all project files. Stop
the services with the original kit. From this folder use the new kit's
`scorchkit-project upgrade`, then its `up` and `doctor` commands.
Retain the old kit. Stop the new kit and use the previous executable's
`rollback` and `up` to restore the previous managed template. The version
1 family supports compatible layouts. A managed edit or different layout
requires explicit reconciliation before updating. Keep a separate
backup of project-owned files, including local modules.

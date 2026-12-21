---
name: scorchkit-model-setup
description: Help choose, configure, switch or troubleshoot an OMP provider or model for this project and its delegated roles. Use only for model setup and routing questions.
---

# Choose a model for this project

Respect the operator's choice of provider. Keep model selection in native OMP.
The six project roles specify their jobs and tools. Leave their model fields
unset and omit model overrides when delegating unless the operator explicitly
requests different routing. OMP can apply the operator's own overrides.

## Connect or switch

1. If a working model is already selected, keep it unless a change was requested.
   For first use, run `omp setup` in a trusted folder outside the project. A
   developer with no connected model can follow these steps directly.
2. For a built-in provider use OMP's account flow. For a custom endpoint follow
   [OMP's provider guide](https://github.com/can1357/oh-my-pi/blob/main/docs/providers.md).
   For Blackfrost only, open the [optional test profile](references/blackfrost.md).
   Preserve unrelated provider entries. Explain the effect on other projects
   before changing a user-wide default.
3. Let the operator handle sign-in privately. Never request a key in chat,
   inspect a secret store or place account data in this project, a container
   or an agent definition. Keep credentials out of logs and shared summaries.
4. Within OMP, use `/model` to choose the intended model. A new provider file
   may require reopening OMP. Check the displayed provider and model before
   sending project information. Interactive prompts include the project name
   and cached inventory metadata.

## Verify delegation

From this project, run `omp render-system --tool task` to check registration.
Look for sk-build, sk-audit, sk-session, sk-tenancy, sk-close and sk-report-builder.
This checks discovery only.

For a live test, confirm the recipient, data and possible charges with the
operator. Use a disposable, empty project and a fictional assignment. Have
the manager ask one reviewer what evidence is missing. Verify the task
completed, which model handled it and what the reviewer returned. Report
an unavailable task or model clearly. Never silently route to another provider.

If chat works but delegation fails, check the manager's tool-calling support,
available context, task permissions and OMP role overrides. For a formatter,
the chosen model must also support its editing tools. A user can change
models in OMP without a ScorchKit rebuild.

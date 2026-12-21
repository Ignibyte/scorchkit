# Optional Blackfrost setup for OMP

Use this example only when the operator selects Blackfrost. This example uses
OMP 19.8.4. Check that the model is still offered
for the chosen account. Skip this file for every other provider.

1. In a private editor, merge the provider below into the user file
   `~/.omp/agent/models.yml`. Create the file if absent. If `providers`
   already exists, add only its `blackfrost` entry. Keep any existing
   customization unless the operator requests a change.

```yaml
providers:
  blackfrost:
    baseUrl: https://blackfrostai.com/api/v1
    api: openai-completions
    apiKey: BLACKFROST_API_KEY
    models:
      - id: DeepSeek-V4.1-Flash-1214-Derisked
        name: DeepSeek V4.1 Flash
        reasoning: false
        contextWindow: 128000
        maxTokens: 4096
```

2. `BLACKFROST_API_KEY` names an environment variable. Leave that name in
   the file and supply its value privately to the OMP process using your
   usual credential manager. A missing variable can cause OMP to send the
   variable name as a literal value. If your OMP account already uses
   a trusted credential helper, retain that configuration. Never paste
   a secret into the example or ask an agent to read your Keychain.
3. Run `omp models blackfrost` to check that OMP lists the model. Listing
   succeeds even without a usable key. Start `omp` and use `/model` to select
   the model. Setting a default is optional and affects other OMP sessions.
4. If you want to verify live access, use a harmless test prompt in an
   empty, trusted directory first. Confirm the intended recipient and cost
   before sending it. Then return to the project and run `omp`.

To switch providers, choose another configured model in OMP. You can
leave this entry unused. No ScorchKit service or role depends on it.

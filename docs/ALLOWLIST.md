# Model and inference provider allow list (0.6.7)

Console: Endpoints > edit a profile > "Model and inference provider allow list". API: the `allow` object on `POST/PUT /api/profiles`, or on `POST /api/desktop-configs` for a config made without a profile (a config with a profile always uses the profile's list).

Off and empty by default. There is no default list and no default policy. Saving a list that is on but empty in models or providers works (it is a deliberate lock-everything state) and the console warns about it. Every change to a profile's list is written to the admin audit log as `allowlist.update`. Entries that name a Chinese model family are refused, the same as everywhere else in endpoint profiles.

Delivery: inside the signed endpoint profile (re-delivered on every `GET /v1/profile` sync), in the signed `.gtlogcfg` payload (`allow`, with an informational `header.allow`), and in the `/v1/enroll` answer (`allow`). Desktop 4.3.72 or later enforces it.

```json
"allow": {
  "enabled": true,                  // false or absent: no restriction at all
  "models": {
    "families":  ["llama", "gemma"],              // prefix match on the model family, case-insensitive
    "exact":     ["gemma2:2b", "llama3.2:3b"],    // exact model id or name, case-insensitive
    "patterns":  ["qwen2.5:*b-instruct", "*-it"]  // glob: * matches any characters, ? one character
  },
  "providers": {
    "exact":    ["ollama", "built-in llama.cpp", "api.openai.com"],   // provider / engine label or host, case-insensitive
    "patterns": ["*.openai.azure.com"]
  },
  "locked": true,                   // the Desktop user cannot change or turn off the list
  "mode": "block"                   // "block": anything not approved is refused. Reserved: "warn".
}
```

Rules for the Desktop
1. A model is approved when `enabled` is true and it matches ANY of `models.families`, `models.exact` or `models.patterns`. A provider is approved when it matches ANY of `providers.exact` or `providers.patterns`.
2. A request is allowed only when BOTH the model and the provider are approved. If a list (models or providers) is empty while `enabled` is true, nothing is approved in that list: that is a deliberate "lock everything" state, and EM shows a warning when an administrator saves it.
3. Enforce in the single place a chat, agent, embedding, speed test or benchmark picks its model and provider. Refuse with the message "This model or provider is not on the approved list set by your administrator." Local and remote engines are both covered.
4. The model picker shows approved models only; with `locked`, the user cannot add a model or provider that is not approved.
5. Log each refusal as an event `kind: "model_change"`, `action: "blocked_by_allowlist"`, with the model and provider.
6. A newer signed config or profile replaces the older `allow` section as a whole.
7. EM validates: lists of strings (200 characters each, 500 entries per list), patterns only use `*` and `?`, and `enabled: true` with `locked` needs a signed config.
8. Matching of `families`: family is the model id up to the first `:`, `-` or digit boundary (`llama3.2:3b` has family `llama`). If the Desktop knows the family from the model metadata it uses that.

Console: Policy > "Model and inference provider allow list": toggle, approved models (family, exact, pattern), approved providers, "Lock the Desktop" checkbox. Off and empty until set.

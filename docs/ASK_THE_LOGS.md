# Ask the logs (0.6.7)

An admin and auditor chatbot that answers questions about this server's records: "Which hosts logged errors yesterday?", "Who changed their default model this week?", "How many web views did LAB-PC-07 have per day?".

## How answers are made

The model never writes SQL. It can only call three fixed, read-only tools whose queries are written in the server with parameters and whitelisted columns:

- `search_records`: individual records (id, time, type, kind, name, level, device, user, model, provider and the first 300 characters of the message), at most 50 per call. Conversation text (prompts and responses) is never returned.
- `count_records`: counts, optionally grouped by type, kind, name, level, device, user, model, provider, day or hour, at most 50 groups.
- `list_devices`: hosts with id, name, hostname, OS, app version, last seen, data mode and country, at most 50.

Each question may run up to 6 lookups and 200 rows in total. Every row has an id, and the answer must cite the ids it used; the console shows the cited rows and flags any citation that was not in the looked-up rows. If the model answers without looking anything up it is asked once to use the tools, and the answer is marked as not grounded if it still does not.

Every question (`logchat.ask`), every tool query with its arguments and row ids (`logchat.query`), every provider change (`logchat.config`) and connection test (`logchat.test`) is written to the admin audit log. Only the auditor and admin roles can ask; only admins can configure. Viewer roles' content rules apply to the tools too.

## Providers

Settings live in the console: **Ask the logs** tab (admins see the provider settings under the chat).

- **External**: any OpenAI-compatible API over https, with a model name and an API key. The key is encrypted with the server master key, masked, never returned and never logged. Your questions and the rows the tools return are sent to that provider.
- **On your network (LAN)**: Ollama or any OpenAI-compatible server (vLLM, LM Studio, llama.cpp server) on a private address (10.x, 172.16-31.x, 192.168.x, .local or a short host name). Data stays on your network.
- **On this server (local)**: a model running on the Endpoint Manager host at 127.0.0.1 / localhost, for example `ollama serve` with a tool-calling model such as `llama3.1:8b`. Data stays on this server.

"Test connection and list models" calls `/models` (OpenAI style) or `/api/tags` (Ollama) and fills the model list. The model must support tool (function) calling.

There are no default limits. An admin can optionally set a per-person daily question limit.

## API

`GET /api/log-chat` (auditor, admin), `PUT /api/log-chat` (admin) `{provider: off|external|lan|local, apiStyle: openai|ollama, baseUrl, model, apiKey?, dailyLimit?}`, `POST /api/log-chat/test` (admin), `POST /api/log-chat/ask {question}` (auditor, admin).

## Limits of 0.6.7

Lookups read local storage only; records already moved to the archive (object storage) are not searched by the chatbot yet.

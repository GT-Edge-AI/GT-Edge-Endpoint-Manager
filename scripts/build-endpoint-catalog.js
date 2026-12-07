#!/usr/bin/env node
'use strict';
// 0.6.5: builds src/geo/endpoint-catalog.json, the choices offered in Endpoint profiles, from GT Edge Desktop's own data:
//   models:     Desktop src/lib/catalog.js (the built-in US / EU model list; each entry links to its official model card)
//   providers:  Desktop src/data/providers.json (researched list with headquarters country), China-based or China-owned removed
//   fedramp:    Desktop src/data/fedramp-allow.json (FedRAMP Moderate/High or 20x authorizations, for US Military)
//   blocked:    Desktop src/data/cn-model-providers.json (Chinese model developers and their model families: never offered)
// Usage: node scripts/build-endpoint-catalog.js /path/to/desktop-repo [desktop version]
const fs = require('fs'); const path = require('path');
const root = process.argv[2]; if (!root) { console.error('usage: build-endpoint-catalog.js <desktop repo> [version]'); process.exit(2); }
const version = process.argv[3] || JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version;
const catalog = require(path.resolve(root, 'src/lib/catalog.js'));
const prov = JSON.parse(fs.readFileSync(path.join(root, 'src/data/providers.json'), 'utf8'));
const fed = JSON.parse(fs.readFileSync(path.join(root, 'src/data/fedramp-allow.json'), 'utf8'));
const cn = JSON.parse(fs.readFileSync(path.join(root, 'src/data/cn-model-providers.json'), 'utf8'));
const families = [...new Set(cn.providers.flatMap((p) => [...(p.families || []), p.name.replace(/\s*\(.*\)$/, '')]))];
const extra = ['Qwen', 'QwQ', 'DeepSeek', 'Kimi', 'Moonshot', 'GLM', 'ChatGLM', 'CodeGeeX', 'Zhipu', 'MiniMax', 'abab', 'ERNIE', 'Hunyuan', 'Doubao', 'Seed-OSS', 'Yi', 'StepFun', 'Step-', 'Spark', 'SenseNova', 'InternLM', 'InternVL', 'Baichuan', 'Pangu', 'Skywork', 'Aquila', 'THUDM', 'zai-org', 'deepseek-ai', 'MiniMaxAI', 'baichuan-inc', '01-ai', 'tencent', 'baidu', 'ByteDance-Seed', 'stepfun-ai', 'OpenGVLab', 'moonshotai', 'BAAI'];   // Hugging Face organisations of the same developers
const blocked = [...new Set([...families, ...extra])].filter(Boolean).sort();
const isCn = (s) => /china/i.test(String(s || ''));
const out = {
  source: { desktopVersion: version, models: 'GT Edge Desktop src/lib/catalog.js', providers: `GT Edge Desktop src/data/providers.json (${prov.updated || ''})`, fedramp: `GT Edge Desktop src/data/fedramp-allow.json (${fed.checkedAt || ''}): ${fed.rule}`, blocked: `GT Edge Desktop src/data/cn-model-providers.json (${cn.asOf || ''})` },
  models: catalog.map((m) => ({ id: m.id, name: m.name, official: m.official, ollama: m.ollama || null, card: m.card || (m.official ? 'https://huggingface.co/' + m.official : null), ramGB: m.ramGB || null })),
  providers: prov.providers.filter((p) => !isCn(p.country) && !(p.parentCountry && isCn(p.parentCountry))).map((p) => ({ id: p.id, name: p.name, country: p.country, region: p.region || null, website: p.website || null })),
  fedramp: fed.entries.map((e) => ({ id: e.id, provider: e.provider, offering: e.offering, service: e.service, level: e.level, marketplace: e.marketplace })),
  blockedFamilies: blocked,
  engines: [{ id: 'llamacpp', name: 'llama.cpp (built in)' }, { id: 'ollama', name: 'Ollama' }, { id: 'remote', name: 'External inference providers' }],
};
// sanity: nothing offered may match a blocked family
const re = new RegExp('\\b(' + blocked.map((b) => b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')', 'i');
for (const m of out.models) if (re.test(m.name) || re.test(m.official || '') || re.test(m.ollama || '')) throw new Error('blocked family in catalog: ' + m.id);
process.stdout.write(JSON.stringify(out, null, 1) + '\n');

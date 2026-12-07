#!/usr/bin/env python3
"""Builds src/geo/countries.json (0.6.4): the Deployment country list and each country's GT Edge Desktop data mode.

Sources (nothing typed by hand except the documented rules below):
  Country codes and names: ISO 3166-1, as shipped by Debian iso-codes (/usr/share/iso-codes/json/iso_3166-1.json).
  Regions: World Bank country classification, https://api.worldbank.org/v2/country?format=json&per_page=400
  EU member states: https://european-union.europa.eu/principles-countries-history/eu-countries_en
  EEA EFTA states (Iceland, Liechtenstein, Norway): https://www.efta.int/eea
Rules, mirroring the Desktop data modes (desktop src/lib/regions.js):
  EU 27 + EEA EFTA + United Kingdom -> eu ("EEA + UK database"). United States -> us. Canada -> ca.
  World Bank Latin America & Caribbean -> latam; Middle East, North Africa, Afghanistan & Pakistan -> mena;
  Sub-Saharan Africa -> africa; South Asia -> india.
  East Asia & Pacific: CN, HK, MO, TW, JP, KR, KP, MN -> eastasia (Desktop label "East Asia (JP, KR, CN, TW)");
  ASEAN members + Timor-Leste -> sea; AU, NZ -> oceania; the rest -> other.
  Everything else (rest of Europe and Central Asia, other territories) -> other ("Regional / Other").
Snapshot used (fetched 2026-12-07): scripts/worldbank-countries-2026-12-07.json (iso2, name, region).
Usage: python3 scripts/build-countries.py /path/to/worldbank.json > src/geo/countries.json
"""
import json, sys
iso = json.load(open('/usr/share/iso-codes/json/iso_3166-1.json'))['3166-1']
raw = json.load(open(sys.argv[1]))
wb = {c['iso2']: c['region'] for c in raw} if isinstance(raw[0], dict) and 'iso2' in raw[0] else {c['iso2Code']: c['region']['value'].strip() for c in raw[1] if c['region']['id'] != 'NA'}
EU = 'AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT RO SK SI ES SE'.split()
EEA_EFTA = 'IS LI NO'.split()
EAST = 'CN HK MO TW JP KR KP MN'.split()
SEA = 'BN KH ID LA MY MM PH SG TH VN TL'.split()   # ASEAN members + Timor-Leste
WBMAP = {'Latin America & Caribbean': 'latam', 'Middle East, North Africa, Afghanistan & Pakistan': 'mena', 'Sub-Saharan Africa': 'africa', 'South Asia': 'india'}
def mode(a2):
    if a2 in EU or a2 in EEA_EFTA or a2 == 'GB': return 'eu'
    if a2 == 'US': return 'us'
    if a2 == 'CA': return 'ca'
    if a2 in EAST: return 'eastasia'
    if a2 in SEA: return 'sea'
    if a2 in ('AU', 'NZ'): return 'oceania'
    return WBMAP.get(wb.get(a2, ''), 'other')
out = []
for c in iso:
    name = c.get('common_name') or c['name']
    out.append({'code': c['alpha_2'], 'name': name, 'worldBankRegion': wb.get(c['alpha_2']), 'mode': mode(c['alpha_2'])})
out.sort(key=lambda x: x['name'])
print(json.dumps({'source': {'countries': 'ISO 3166-1 (Debian iso-codes)', 'regions': 'World Bank country classification (api.worldbank.org/v2/country)', 'eu': 'european-union.europa.eu EU countries; EEA EFTA: efta.int/eea'}, 'countries': out}, indent=0, ensure_ascii=False))

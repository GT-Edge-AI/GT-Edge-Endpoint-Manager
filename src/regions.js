'use strict';
// 0.6.4 (Tom, Dec 7 1:17-1:20 PM): the Deployment country and the GT Edge Desktop data mode this server is locked to.
// The modes mirror GT Edge Desktop src/lib/regions.js (4.3.65): same ids, labels and meanings. The Endpoint Manager does not
// route inference, so the endpoint lists stay in Desktop; only the mode identity travels (in /v1/info and the config file).
// Countries: ISO 3166-1; country -> mode: World Bank regions + EU/EEA lists (see scripts/build-countries.py).
const MODES = [
  { id: 'us', label: 'US Business', short: 'US', kind: 'region', dataLabel: 'North America database + document store' },
  { id: 'usmil', label: 'US Military', short: 'US MIL', kind: 'military', dataLabel: 'Separate US Military database + document store (no sync). FedRAMP authorized providers only.' },
  { id: 'ca', label: 'Canada', short: 'CA', kind: 'region', dataLabel: 'Canada database + document store' },
  { id: 'latam', label: 'Latin America & Caribbean', short: 'LATAM', kind: 'region', dataLabel: 'Latin America database + document store' },
  { id: 'eu', label: 'EU / EEA', short: 'EU', kind: 'region', dataLabel: 'EEA + UK database + document store' },
  { id: 'mena', label: 'Middle East & North Africa', short: 'MENA', kind: 'region', dataLabel: 'Middle East database + document store' },
  { id: 'africa', label: 'Sub-Saharan Africa', short: 'AFR', kind: 'region', dataLabel: 'Africa database + document store' },
  { id: 'india', label: 'India & South Asia', short: 'IN', kind: 'region', dataLabel: 'India / South Asia database + document store' },
  { id: 'eastasia', label: 'East Asia (JP, KR, CN, TW)', short: 'E ASIA', kind: 'region', dataLabel: 'East Asia database + document store' },
  { id: 'sea', label: 'Southeast Asia', short: 'SEA', kind: 'region', dataLabel: 'Southeast Asia database + document store' },
  { id: 'oceania', label: 'Australia & New Zealand', short: 'ANZ', kind: 'region', dataLabel: 'Australia / New Zealand database + document store' },
  { id: 'other', label: 'Regional / Other', short: 'RoW', kind: 'region', dataLabel: 'Regional database + document store (rest of world)' },
  { id: 'private', label: 'Private Mode', short: 'PRIVATE', kind: 'private', noRemote: true, dataLabel: 'Models on each computer only; nothing leaves the host' }
];
const BY_ID = Object.fromEntries(MODES.map((m) => [m.id, m]));
const DATA = require('./geo/countries.json');
const COUNTRIES = DATA.countries;
const BY_CODE = Object.fromEntries(COUNTRIES.map((c) => [c.code, c]));
const country = (code) => BY_CODE[String(code || '').toUpperCase()] || null;
// Modes a sysadmin may lock a country to: the country's own region, Private Mode, Regional / Other, and US Military for the United States only.
function allowedModes(code) {
  const c = country(code); if (!c) return [];
  const ids = [c.mode]; if (c.code === 'US') ids.push('usmil'); ids.push('private'); if (!ids.includes('other')) ids.push('other');
  return ids.map((id) => BY_ID[id]);
}
const summary = (lock) => (lock ? { locked: true, country: lock.country, countryName: lock.country_name, mode: lock.mode, modeLabel: (BY_ID[lock.mode] || {}).label || lock.mode, lockedAt: lock.locked_at, lockedBy: lock.locked_by } : { locked: false });
module.exports = { MODES, BY_ID, COUNTRIES, SOURCES: DATA.source, country, allowedModes, summary };

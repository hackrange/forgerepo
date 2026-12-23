// Portal API, rule list filters, shared with export.
// Author: Tim Rice

const ecosystems = require('../../ecosystems');
const rules = require('../../db/repositories/rules');
const { fail } = require('../../lib/errors');
const { str, likeTerm, oneOf } = require('../../lib/validate');

// a version as it can sit in a rule's range: on its own, in a list, after an operator or a v. 8.21.3 is not 8.21.30
// and not 18.21.3. everything typed is escaped, * is the one wildcard and stops at the next version in the list
function versionRegex(version) {
  const body = version.replace(/\*+/g, '*').replace(/[.+?^${}()|[\]\\-]/g, '\\$&').replace(/\*/g, '[^ ,|]*');
  return `(^|[^0-9A-Za-z.-])v?${body}($|[^0-9A-Za-z.+-])`;
}

// ways people type one package at one version: ws@8.21.3, ws 8.21.3, ws==8.21.3, ws-8.21.3. "ws" in quotes or ws@
// is that exact name at any version. null = an ordinary search.
// the hyphen one is a guess (a name can end in -2.0), so loose keeps the plain search alongside it
function exactSearch(raw) {
  const quoted = /^"([^"]+)"$/.exec(raw);
  if (quoted) return { name: quoted[1].trim(), version: null, loose: false };
  const at = raw.lastIndexOf('@');
  let name = null;
  let version = null;
  let loose = false;
  let m;
  if (at > 0) {
    name = raw.slice(0, at);
    version = raw.slice(at + 1);
  } else if ((m = /^(\S+?)==\s*(\S+)$/.exec(raw)) || (m = /^(\S+)\s+v?(\d\S*)$/.exec(raw))) {
    [, name, version] = m;
  } else if ((m = /^(\S+)-v?(\d+(?:\.[\w*]+)+\S*)$/.exec(raw))) {
    [, name, version] = m;
    loose = true;
  } else {
    return null;
  }
  name = name.trim();
  version = version.trim().replace(/^v(?=\d)/, '');
  if (!name || /\s/.test(name) || /\s/.test(version)) return null;
  return { name, version: version ? versionRegex(version) : null, loose };
}

// checked here, turned into SQL by the repository. the list and the export share it so they can't drift
function parseRuleFilters(query) {
  const kind = oneOf(query.kind, ['allow', 'deny'], null);
  const ecosystem = query.ecosystem ? String(query.ecosystem) : null;
  if (ecosystem && !ecosystems.get(ecosystem)) fail(400, 'that is not a kind of registry this box knows about');
  const search = str(query.q, 200, 'search');
  const cached = oneOf(query.cached, ['yes', 'no'], null);
  const vuln = oneOf(query.vuln, ['yes', 'no'], null);
  const expiry = oneOf(query.expiry, ['temporary', 'expired', 'permanent'], null);
  const versions = oneOf(query.versions, ['any', 'pinned', 'range'], null);
  // '' any, 'none' = covers everyone, a number = that one
  const scope = (raw) => {
    const text = raw === undefined ? '' : String(raw);
    if (text === 'none') return 'none';
    return /^[1-9]\d{0,9}$/.test(text) ? Number(text) : null;
  };
  return {
    ecosystem, kind, application: scope(query.application), environment: scope(query.environment),
    search: search ? likeTerm(search) : null, exact: search ? exactSearch(search) : null, cached, vuln, expiry, versions
  };
}

// the export has to match the list, images judged on disk included
async function ruleFilters(query) {
  return rules.filterClause(await require('../../services/rules').withImageCache(parseRuleFilters(query)));
}

module.exports = { parseRuleFilters, ruleFilters, exactSearch };

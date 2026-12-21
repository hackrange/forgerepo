// ForgeRepo portal: rules.
// Author: Tim Rice

import { state } from './state.js';
import { ecoHints, ecoName, ecoPkg, ecoSelect } from './ecosystems.js';
import { h, link } from './dom.js';
import { can, clear, modal, notice, pager, table, when } from './ui.js';
import { api, download } from './api.js';
import { section } from './frame.js';
import { route } from './routing.js';

var rulesPage = 1;
var rulesLimit = 50;
var rulesFilter = { ecosystem: '', kind: '', q: '', cached: '', vuln: '', application: '', environment: '', expiry: '', versions: '' };

// shared by the list and its export so they match
function rulesQuery() {
  return (rulesFilter.ecosystem ? '&ecosystem=' + rulesFilter.ecosystem : '') +
    (rulesFilter.kind ? '&kind=' + rulesFilter.kind : '') +
    (rulesFilter.cached ? '&cached=' + rulesFilter.cached : '') +
    (rulesFilter.vuln ? '&vuln=' + rulesFilter.vuln : '') +
    (rulesFilter.expiry ? '&expiry=' + rulesFilter.expiry : '') +
    (rulesFilter.versions ? '&versions=' + rulesFilter.versions : '') +
    (rulesFilter.application ? '&application=' + encodeURIComponent(rulesFilter.application) : '') +
    (rulesFilter.environment ? '&environment=' + encodeURIComponent(rulesFilter.environment) : '') +
    (rulesFilter.q ? '&q=' + encodeURIComponent(rulesFilter.q) : '');
}

// pinned rules count exact versions on disk. 3 of 5 pins is NOT cached
function cacheCell(r) {
  //null means that kind of registry has nothing cached to count
  if (r.cached_versions === null || r.cached_versions === undefined) return h('span', { class: 'muted' }, ['n/a']);
  if (r.pattern.indexOf('*') >= 0) return h('span', { class: 'muted' }, ['n/a']);
  if (r.pinned_versions === null || r.pinned_versions === undefined) {
    return Number(r.cached_versions) > 0
      ? String(r.cached_versions)
      : h('span', { class: 'muted' }, ['none']);
  }
  var have = Number(r.cached_pins);
  var want = Number(r.pinned_versions);
  // an image can be half downloaded, the note says how far it got
  var note = r.cache_note ? h('div', { class: 'hint' }, [r.cache_note]) : null;
  if (!have) return h('span', { class: 'muted' }, ['0 of ' + want, note]);
  return h('span', { class: have >= want ? null : 'warn' }, [have + ' of ' + want, note]);
}

// pinned = check those versions, otherwise the name. wildcards name nothing, skip
function vulnCell(r) {
  if (r.pattern.indexOf('*') >= 0) return h('span', { class: 'muted' }, ['n/a']);
  var n = Number(r.vuln_findings) || 0;
  if (!n) return h('span', { class: 'muted' }, ['none']);
  var worst = String(r.vuln_worst || '').toLowerCase();
  return h('span', { class: r.vuln_worst === 'CRITICAL' || r.vuln_worst === 'HIGH' ? 'deny' : 'warn' },
    [n + (worst ? ' ' + worst : '')]);
}

// datetime-local wants local time with no zone, toISOString is UTC. off by your timezone otherwise
function localInput(ms) {
  var d = new Date(ms);
  var pad = function (n) { return (n < 10 ? '0' : '') + n; };
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes());
}

// a date box plus the presets people actually want. value() is ISO in UTC, or '' for never
function expiryPick(ts) {
  var input = h('input', { type: 'datetime-local', value: ts ? localInput(Number(ts) * 1000) : '' });
  function preset(label, days) {
    return link(label, function () { input.value = days ? localInput(Date.now() + days * 86400000) : ''; });
  }
  var el = h('div', null, [
    h('label', null, ['Expires']), input,
    h('div', { class: 'hint' }, [preset('1 day', 1), ' · ', preset('7 days', 7), ' · ', preset('30 days', 30), ' · ',
      preset('90 days', 90), ' · ', preset('never', 0)])
  ]);
  return {
    el: el,
    value: function () {
      if (!input.value) return '';
      var d = new Date(input.value);
      return isNaN(d.getTime()) ? input.value : d.toISOString();
    }
  };
}

function expiryCell(r) {
  if (!r.expires_ts) return h('span', { class: 'muted' }, ['never']);
  var when = new Date(Number(r.expires_ts) * 1000).toLocaleString();
  if (Number(r.expired)) return h('span', { class: 'deny', title: 'the engine ignores this rule now' }, ['expired ' + when]);
  var left = Number(r.expires_ts) * 1000 - Date.now();
  // under 3 days left gets the yellow, so nobody is surprised on monday
  return h('span', { class: left < 3 * 86400000 ? 'warn' : null }, [when]);
}

// each pinned version on its own, the ones with advisories in red so you don't have to go hunting
var SEV_ORDER = ['UNKNOWN', 'LOW', 'MODERATE', 'MEDIUM', 'HIGH', 'CRITICAL'];
function versionsCell(r) {
  if (!r.version_range) return 'any';
  var bad = {};
  String(r.vuln_versions || '').split(',').forEach(function (pair) {
    var at = pair.lastIndexOf('=');
    if (at <= 0) return;
    var v = pair.slice(0, at);
    var sev = pair.slice(at + 1).toUpperCase();
    (bad[v] = bad[v] || []).push(sev);
  });
  if (!r.vuln_versions) return r.version_range;
  var parts = r.version_range.split(' || ');
  var out = [];
  parts.forEach(function (v, i) {
    if (i) out.push(' || ');
    var sevs = bad[v.trim()];
    if (!sevs) { out.push(v); return; }
    var worst = sevs.slice().sort(function (a, b) { return SEV_ORDER.indexOf(b) - SEV_ORDER.indexOf(a); })[0];
    out.push(h('a', {
      href: '#', class: 'deny vuln-ver',
      title: v.trim() + ' has ' + sevs.length + ' advisor' + (sevs.length > 1 ? 'ies' : 'y') + ', worst ' + worst.toLowerCase() + '. Click for details',
      onclick: function (e) { e.preventDefault(); versionModal(r, v.trim()); }
    }, [v]));
  });
  return h('span', null, out);
}

// a red version: what's wrong with it, and take it out of the rule or leave it
function versionModal(r, version) {
  var body = h('div', null, [h('p', { class: 'muted' }, ['Loading the advisories...'])]);
  var box = modal(r.pattern + ' ' + version, body);
  api('GET', '/rules/' + r.id + '/advisories?version=' + encodeURIComponent(version)).then(function (d) {
    var pins = String(r.version_range).split(' || ').map(function (p) { return p.trim(); });
    var rest = pins.filter(function (p) { return p !== version; });
    var out = h('div', null, []);
    var close = h('button', { type: 'button', onclick: function () { box.close(); } }, ['Close']);
    var remove = null;
    if (can('rules:write') && rest.length) {
      remove = h('button', {
        type: 'button', class: 'danger',
        onclick: function () {
          // the rest of the rule rides along untouched, only the range changes
          api('PATCH', '/rules/' + r.id, { version_range: rest.join(' || ') })
            .then(function () { box.close(); route(); })
            .catch(function (e) { out.appendChild(notice(e.message, 'err')); });
        }
      }, ['Remove ' + version + ' from this rule']);
    }
    box.set(h('div', null, [
      table(['Severity', 'Advisory', 'Summary', 'Fixed in'], d.advisories.map(function (a) {
        var sev = String(a.severity || 'unrated');
        return [
          h('span', { class: /CRITICAL|HIGH/i.test(sev) ? 'deny' : 'warn' }, [sev.toLowerCase()]),
          [a.cves, a.advisories].filter(Boolean).join(' ').slice(0, 200),
          a.summary || '',
          a.fixed_in || ''
        ];
      })),
      h('p', { class: 'hint' }, [
        rest.length
          ? 'Removing it leaves the rule pinned to ' + rest.length + ' other version' + (rest.length > 1 ? 's' : '') + ', everything else about the rule stays.'
          : 'This is the only version the rule pins. Taking it out would make the rule cover every version, so disable or delete the rule instead.'
      ]),
      out,
      h('div', null, [remove, close])
    ]));
  }).catch(function (e) { box.set(notice(e.message, 'err')); });
}

// who a rule covers, in words
function scopeLabel(appName, envName, appId, envId) {
  var app = appId ? (appName || 'a deleted application') : null;
  var env = envId ? (envName || 'a deleted environment') : null;
  if (app && env) return app + ' in ' + env;
  if (app) return app + ', any environment';
  if (env) return env + ', any application';
  return 'everyone';
}

// one application or environment, or blank for everyone. retired only shows when it is already the pick
function scopePick(entries, current, blankLabel) {
  return h('select', null, [h('option', { value: '' }, [blankLabel])].concat((entries || []).filter(function (x) {
    return !x.retired || String(x.id) === String(current);
  }).map(function (x) {
    return h('option', { value: String(x.id), selected: String(current) === String(x.id) }, [x.name + (x.retired ? ' (retired)' : '')]);
  })));
}

function scopeLists() {
  return Promise.all([
    api('GET', '/applications').then(function (d) { return d.entries || []; }).catch(function () { return []; }),
    api('GET', '/environments').then(function (d) { return d.entries || []; }).catch(function () { return []; })
  ]).then(function (r) { return { applications: r[0], environments: r[1] }; });
}

// the same switch as the Dashboard's, as a tick box where the whitelist lives. admins tick, the rest just read it
function autoApproveBox(a) {
  var box = h('input', { type: 'checkbox', id: 'auto-approve-box' });
  box.checked = !!a.on;
  if (!a.canChange) {
    box.setAttribute('disabled', 'disabled');
    box.setAttribute('title', 'only an admin can change this');
  }
  box.addEventListener('change', function () {
    var want = box.checked;
    var why = prompt((want
      ? 'Turn auto approve on?\n\nA request is approved by itself when every file scans clean for malware (ClamAV and ' +
        'any other scanner switched on) and nothing High or Critical is known about it. It is pinned to the exact ' +
        'versions checked. Anything else waits in Requests.'
      : 'Turn auto approve off?\n\nEvery request waits for a person again.') +
      '\n\nWhy? It goes to the admins and into the audit trail.', '');
    if (why === null || !why.trim()) {
      box.checked = !want;
      if (why !== null) alert('Say why.');
      return;
    }
    api('PUT', '/auto-approve', { on: want, reason: why.trim() })
      .then(function () { route(); })
      .catch(function (e) { box.checked = !want; alert(e.message); });
  });
  return h('fieldset', null, [
    h('legend', null, ['Auto approve']),
    h('label', { for: 'auto-approve-box' }, [box, ' Auto approve requests that come back clean']),
    h('p', { class: 'hint' }, [
      'Ticked, a request for a package that is not on the whitelist is approved by itself when every file scans clean ' +
      'for malware (ClamAV and any other scanner switched on) and no High or Critical advisory is known. The allow rule ' +
      'is pinned to the exact versions checked. Anything flagged, unanswered or still cooling off waits in Requests for a person.'
    ]),
    a.by ? h('p', { class: 'hint' }, ['Switched ' + (a.on ? 'on' : 'off') + ' ' + when(a.at) +
      ', by ' + a.by + ': ' + a.reason]) : null
  ]);
}

function viewRules(body) {
  // only offer a type choice when there's more than one, and let go of a stale pick instead of hiding the list
  var types = state.ecosystems || [];
  var typeName = ecoName;
  if (rulesFilter.ecosystem && (types.length < 2 || !types.some(function (t) { return t.id === rulesFilter.ecosystem; }))) {
    rulesFilter.ecosystem = '';
  }
  var query = '?page=' + rulesPage + '&limit=' + rulesLimit + rulesQuery();

  // the tick box is a nice to have, the list still draws without it
  var auto = api('GET', '/auto-approve').catch(function () { return null; });
  return Promise.all([api('GET', '/rules' + query), scopeLists(), auto]).then(function (res) {
    var d = res[0];
    var scopes = res[1];
    section(body, 'Rules',
      'The higher priority wins first. At the same priority a rule for one application or environment beats a rule ' +
      'for everyone, for the tokens it covers, then an exact name beats a wildcard, then a deny beats an allow. ' +
      'With nothing matching, ' + (state.policyMode === 'whitelist' ? 'the package is blocked.' : 'the package is allowed.'));

    if (can('rules:write')) body.appendChild(ruleForm(types, scopes));
    if (res[2]) body.appendChild(autoApproveBox(res[2]));

    var typePick = ecoSelect(types, { all: 'All', value: rulesFilter.ecosystem });
    var search = h('input', { type: 'text', value: rulesFilter.q, placeholder: 'name, note, version, or ws@8.21.3' });
    var kind = h('select', null, [
      h('option', { value: '' }, ['both kinds']),
      h('option', { value: 'allow', selected: rulesFilter.kind === 'allow' }, ['allow only']),
      h('option', { value: 'deny', selected: rulesFilter.kind === 'deny' }, ['deny only'])
    ]);
    var cachedPick = h('select', null, [
      h('option', { value: '' }, ['any cache state']),
      h('option', { value: 'no', selected: rulesFilter.cached === 'no' }, ['not cached']),
      h('option', { value: 'yes', selected: rulesFilter.cached === 'yes' }, ['cached'])
    ]);
    var vulnPick = h('select', null, [
      h('option', { value: '' }, ['any advisory state']),
      h('option', { value: 'yes', selected: rulesFilter.vuln === 'yes' }, ['vulnerable']),
      h('option', { value: 'no', selected: rulesFilter.vuln === 'no' }, ['not vulnerable'])
    ]);
    var versionsFilter = h('select', null, [
      h('option', { value: '' }, ['any kind of versions']),
      h('option', { value: 'any', selected: rulesFilter.versions === 'any' }, ['any (every version)']),
      h('option', { value: 'pinned', selected: rulesFilter.versions === 'pinned' }, ['exact versions']),
      h('option', { value: 'range', selected: rulesFilter.versions === 'range' }, ['ranges'])
    ]);
    var expiryFilter = h('select', null, [
      h('option', { value: '' }, ['any expiry']),
      h('option', { value: 'temporary', selected: rulesFilter.expiry === 'temporary' }, ['temporary, still running']),
      h('option', { value: 'expired', selected: rulesFilter.expiry === 'expired' }, ['expired']),
      h('option', { value: 'permanent', selected: rulesFilter.expiry === 'permanent' }, ['never expires'])
    ]);
    var filterScope = function (entries, current, anyLabel) {
      var sel = scopePick(entries, current === 'none' ? '' : current, anyLabel);
      sel.insertBefore(h('option', { value: 'none', selected: current === 'none' }, ['only rules for everyone']), sel.children[1] || null);
      return sel;
    };
    var appFilter = scopes.applications.length ? filterScope(scopes.applications, rulesFilter.application, 'any application') : null;
    var envFilter = scopes.environments.length ? filterScope(scopes.environments, rulesFilter.environment, 'any environment') : null;
    body.appendChild(h('form', {
      class: 'row',
      onsubmit: function (e) {
        e.preventDefault();
        rulesFilter.ecosystem = typePick ? typePick.value : '';
        rulesFilter.q = search.value.trim();
        rulesFilter.kind = kind.value;
        rulesFilter.cached = cachedPick.value;
        rulesFilter.vuln = vulnPick.value;
        rulesFilter.expiry = expiryFilter.value;
        rulesFilter.versions = versionsFilter.value;
        rulesFilter.application = appFilter ? appFilter.value : '';
        rulesFilter.environment = envFilter ? envFilter.value : '';
        rulesPage = 1;
        route();
      }
    }, [
      typePick ? h('div', null, [h('label', null, ['Type']), typePick]) : null,
      h('div', null, [h('label', null, ['Search']), search]),
      h('div', null, [h('label', null, ['Kind']), kind]),
      appFilter ? h('div', null, [h('label', null, ['Application']), appFilter]) : null,
      envFilter ? h('div', null, [h('label', null, ['Environment']), envFilter]) : null,
      h('div', null, [h('label', null, ['Cache']), cachedPick]),
      h('div', null, [h('label', null, ['Advisories']), vulnPick]),
      h('div', null, [h('label', null, ['Versions']), versionsFilter]),
      h('div', null, [h('label', null, ['Expiry']), expiryFilter]),
      h('div', null, [h('button', { type: 'submit' }, ['Filter'])])
    ]));

    body.appendChild(h('p', { class: 'hint' }, [
      'Search looks inside names, notes and versions, so ws finds every name with ws in it. For one package type ',
      h('code', null, ['ws@8.21.3']), ' to get the rule for ws that names 8.21.3, or ',
      h('code', null, ['"ws"']), ' in quotes for ws alone at any version.'
    ]));

    // the combo people actually want: approved, but nothing on disk yet
    body.appendChild(h('p', { class: 'hint' }, [
      'Cache state counts the exact versions a rule pins, not just anything held for that name, ' +
      'so "2 of 5" means three approved versions would have to come from upstream. ',
      link('Show approved but not cached', function () {
        rulesFilter.kind = 'allow';
        rulesFilter.cached = 'no';
        rulesPage = 1;
        route();
      }),
      ' — tick those and use Cache now below. Wildcard rules are left out of ' +
      '"not cached", since there is no single name to look up and they cannot be warmed.'
    ]));

    // time boxed exceptions that ran out. tick them and use Extend below
    body.appendChild(h('p', { class: 'hint' }, [
      'A rule with an expiry stops counting the moment it runs out, within a few seconds. It stays in the list so you ' +
      'can see what lapsed. ',
      link('Show expired exceptions', function () {
        rulesFilter.expiry = 'expired';
        rulesPage = 1;
        route();
      }),
      ' — tick the ones still needed and use Extend below.'
    ]));

    // allowed, known bad, and nothing to stop it lasting forever. the one that should keep you up
    body.appendChild(h('p', { class: 'hint' }, [
      link('Show vulnerable with no expiry', function () {
        rulesFilter.kind = 'allow';
        rulesFilter.vuln = 'yes';
        rulesFilter.expiry = 'permanent';
        rulesPage = 1;
        route();
      }),
      ' — allow rules covering a version with an advisory that never run out. Use Select vulnerable, then Set expiry ' +
      'below to give them a deadline instead of a forever.'
    ]));

    // the other combo people want: approved AND known bad. yikes
    body.appendChild(h('p', { class: 'hint' }, [
      'Advisories counts what the last vulnerability scan found against the versions a rule ' +
      'covers, so a rule pinned to 4.17.21 is clean when the advisory is against 4.17.20. ',
      link('Show allowed but vulnerable', function () {
        rulesFilter.kind = 'allow';
        rulesFilter.vuln = 'yes';
        rulesPage = 1;
        route();
      }),
      ' — the ',
      link('Vulnerabilities page', function () { window.location.hash = '#cve'; }),
      ' has the advisory behind each one. Wildcard rules are left out of both answers, since ' +
      'there is no single name to look up, and a rule nothing has been scanned for reads as none.'
    ]));

    if (can('rules:export')) {
      body.appendChild(h('fieldset', null, [
        h('legend', null, ['Export what the filter matched']),
        h('p', { class: 'hint' }, [
          'Every rule the filter above matches, not just this page. The columns are the ones ' +
          'the Import / export page writes, so the file imports straight back into any box.'
        ]),
        h('div', null, [
          h('button', {
            type: 'button',
            onclick: function () { download('/rules/export?format=csv' + rulesQuery(), 'forgerepo-rules.csv'); }
          }, ['Export CSV']),
          h('button', {
            type: 'button',
            onclick: function () { download('/rules/export?format=json' + rulesQuery(), 'forgerepo-rules.json'); }
          }, ['Export JSON'])
        ])
      ]));
    }

    // ---- tick boxes and the bulk action bar ----
    var selected = {};
    var boxes = [];
    var writable = can('rules:write');

    var selectAll = h('input', { type: 'checkbox', title: 'select everything on this page' });
    var byId = {};
    d.rules.forEach(function (r) { byId[String(r.id)] = r; });
    var counter = h('span', { class: 'muted' }, ['none selected']);

    var editBox = h('div', null, []);

    function openEditor(r) {
      var pattern = h('input', { type: 'text', value: r.pattern });
      var kind = h('select', null, [
        h('option', { value: 'allow', selected: r.kind === 'allow' }, ['allow']),
        h('option', { value: 'deny', selected: r.kind === 'deny' }, ['deny'])
      ]);
      var range = h('input', { type: 'text', value: r.version_range || '', placeholder: 'any version' });
      var priority = h('input', { type: 'number', value: String(r.priority) });
      var note = h('input', { type: 'text', value: r.note || '' });
      var enabled = h('input', { type: 'checkbox', checked: r.enabled ? 'checked' : null });
      var appEdit = scopePick(scopes.applications, r.application_id || '', 'every application');
      var envEdit = scopePick(scopes.environments, r.environment_id || '', 'every environment');
      var expiresEdit = expiryPick(r.expires_ts);

      // version_range is 128 chars in the db, long || lists run out fast
      var used = h('p', { class: 'hint' }, ['']);
      function measure() {
        var n = range.value.trim().length;
        used.textContent = n + '/128 characters' + (n > 128 ? ' — too long, the save will be refused' : '');
      }
      range.addEventListener('input', measure);

      var extra = h('input', { type: 'text', placeholder: ecoHints(r.ecosystem).version });
      function addVersion() {
        var v = extra.value.trim();
        if (!v) return;
        range.value = range.value.trim() ? range.value.trim() + ' || ' + v : v;
        extra.value = '';
        measure();
      }
      extra.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') { e.preventDefault(); addVersion(); }
      });
      measure();

      editBox.textContent = '';
      editBox.appendChild(h('fieldset', null, [
        h('legend', null, ['Edit ' + (types.length > 1 ? typeName(r.ecosystem) + ' rule ' : '') + r.pattern]),
        h('div', { class: 'row' }, [
          h('div', null, [h('label', null, ['Pattern']), pattern]),
          h('div', null, [h('label', null, ['Kind']), kind]),
          h('div', null, [h('label', null, ['Priority']), priority])
        ]),
        h('div', { class: 'row' }, [
          h('div', null, [h('label', null, ['Application']), appEdit]),
          h('div', null, [h('label', null, ['Environment']), envEdit]),
          expiresEdit.el
        ]),
        h('label', null, ['Version range']), range,
        used,
        h('div', { class: 'row' }, [
          h('div', null, [h('label', null, ['Add a version to the list']), extra]),
          h('div', null, [h('button', { type: 'button', onclick: addVersion }, ['Append with ||'])])
        ]),
        h('p', { class: 'hint' }, [
          'Appending puts " || 1.2.3" on the end, which is how you widen a rule to cover another release. ' +
          'Clearing the box makes the rule cover every version of the package.'
        ]),
        h('label', null, ['Note']), note,
        h('label', null, [enabled, ' Enabled']),
        h('div', null, [
          h('button', {
            onclick: function () {
              api('PATCH', '/rules/' + r.id, {
                pattern: pattern.value.trim(),
                kind: kind.value,
                version_range: range.value.trim(),
                note: note.value.trim(),
                priority: priority.value,
                enabled: enabled.checked,
                expires_at: expiresEdit.value(),
                application_id: appEdit.value,
                environment_id: envEdit.value
              }).then(route).catch(function (e) { alert(e.message); });
            }
          }, ['Save changes']),
          h('button', { onclick: function () { editBox.textContent = ''; } }, ['Cancel'])
        ])
      ]));
      editBox.scrollIntoView({ block: 'nearest' });
    }

    function refreshCount() {
      var n = Object.keys(selected).length;
      counter.textContent = n ? n + ' of ' + d.rules.length + ' on this page selected' : 'none selected';
    }

    selectAll.addEventListener('change', function () {
      boxes.forEach(function (b) {
        b.checked = selectAll.checked;
        if (selectAll.checked) selected[b.value] = true;
        else delete selected[b.value];
      });
      refreshCount();
    });

    function bulk(action, question, extra) {
      var ids = Object.keys(selected).map(Number);
      if (!ids.length) return alert('Tick a few rules first.');
      if (question && !confirm(question.replace('%n', ids.length))) return;
      var payload = { ids: ids, action: action };
      Object.keys(extra || {}).forEach(function (k) { payload[k] = extra[k]; });
      api('POST', '/rules/actions', payload)
        .then(function (r) {
          if (r.skipped && r.skipped.length) {
            alert('Changed ' + r.affected + '. Skipped ' + r.skipped.length + ':\n\n' +
              r.skipped.slice(0, 10).map(function (s) { return (s.pattern || s.id) + ': ' + s.error; }).join('\n'));
          }
          route();
        })
        .catch(function (e) { alert(e.message); });
    }

    var ruleCols = [{ label: selectAll }, 'Pattern', 'Kind', 'Versions', 'Applies to', { label: 'Cached', num: true },
      { label: 'Advisories', num: true }, 'Expires', 'Note', { label: 'Priority', num: true }, 'Added by', 'Actions'];
    body.appendChild(table(
      ruleCols,
      d.rules.map(function (r) {
        var tick = h('input', { type: 'checkbox', value: String(r.id) });
        if (!writable) tick.setAttribute('disabled', 'disabled');
        tick.addEventListener('change', function () {
          if (tick.checked) selected[r.id] = true;
          else delete selected[r.id];
          refreshCount();
        });
        boxes.push(tick);

        var actions = h('span', { class: 'actions' }, []);
        if (can('rules:write')) {
          actions.appendChild(link('edit', function () { openEditor(r); }));
          actions.appendChild(link(r.enabled ? 'disable' : 'enable', function () {
            api('PATCH', '/rules/' + r.id, { enabled: !r.enabled }).then(route).catch(function (e) { alert(e.message); });
          }));
          actions.appendChild(link('flip to ' + (r.kind === 'allow' ? 'deny' : 'allow'), function () {
            api('PATCH', '/rules/' + r.id, { kind: r.kind === 'allow' ? 'deny' : 'allow' })
              .then(route).catch(function (e) { alert(e.message); });
          }));
          actions.appendChild(link('delete', function () {
            if (!confirm('Delete the rule for ' + r.pattern + '?')) return;
            api('DELETE', '/rules/' + r.id).then(route).catch(function (e) { alert(e.message); });
          }, 'deny'));
        }
        var cells = [
          tick,
          ecoPkg(r.ecosystem || 'npm', r.pattern),
          h('span', { class: r.kind === 'allow' ? 'allow' : 'deny' }, [r.kind + (r.enabled ? '' : ' (off)') + (Number(r.expired) ? ' (expired)' : '')]),
          versionsCell(r),
          h('span', { class: r.application_id || r.environment_id ? null : 'muted' }, [scopeLabel(r.application_name, r.environment_name, r.application_id, r.environment_id)]),
          cacheCell(r),
          vulnCell(r),
          expiryCell(r),
          r.note || '',
          String(r.priority),
          r.created_by || '',
          actions
        ];
        return cells;
      })
    ));

    body.appendChild(editBox);

    if (writable && d.rules.length) {
      body.appendChild(h('fieldset', null, [
        h('legend', null, ['Do this to the ticked rules']),
        h('p', { class: 'hint' }, ['The box in the header ticks everything on this page, not the whole filtered set.']),
        counter,
        h('div', null, [
          h('button', { onclick: function () { bulk('allow', 'Make %n rule(s) allow?'); } }, ['Flip to allow']),
          h('button', { onclick: function () { bulk('deny', 'Make %n rule(s) deny?'); } }, ['Flip to deny']),
          h('button', { onclick: function () { bulk('enable'); } }, ['Enable']),
          h('button', { onclick: function () { bulk('disable'); } }, ['Disable']),
          h('button', { class: 'danger', onclick: function () { bulk('delete', 'Delete %n rule(s)? This cannot be undone.'); } }, ['Delete'])
        ])
      ]));

      // a deadline for rules that have none, or a new one for those that do
      var setTo = expiryPick(Math.floor(Date.now() / 1000) + 30 * 86400);
      body.appendChild(h('fieldset', null, [
        h('legend', null, ['Set an expiry on the ticked rules']),
        h('p', { class: 'hint' }, [
          'Puts this date on every ticked rule, the ones that never expired included, replacing whatever date they had. ' +
          'When it passes the rule stops counting and anything it alone let in is removed from the cache. ',
          link('Select vulnerable', function () {
            var n = 0;
            boxes.forEach(function (b) {
              var row = byId[b.value];
              var on = !!(row && Number(row.vuln_findings) > 0);
              b.checked = on;
              if (on) { selected[b.value] = true; n += 1; } else delete selected[b.value];
            });
            refreshCount();
            if (!n) alert('Nothing on this page covers a version with an advisory.');
          }),
          ' ticks every rule on this page with one.'
        ]),
        setTo.el,
        h('div', null, [h('button', {
          onclick: function () {
            var at = setTo.value();
            if (!at) return alert('Pick a date, or use the editor to make a rule permanent again.');
            bulk('expire', 'Set %n rule(s) to expire ' + new Date(at).toLocaleString() + '?', { expires_at: at });
          }
        }, ['Set expiry'])])
      ]));

      // more time on a time boxed exception, expired or not
      var extendDays = h('input', { type: 'number', value: '30', min: '1', max: '365' });
      body.appendChild(h('fieldset', null, [
        h('legend', null, ['Extend the ticked rules']),
        h('p', { class: 'hint' }, [
          'Adds the days to whichever is later, the current expiry or right now, so an exception that ran out last ' +
          'week gets the full stretch from today. Rules that never expire are skipped. Up to 365 days at a time.'
        ]),
        h('div', { class: 'row' }, [
          h('div', null, [h('label', null, ['Days']), extendDays]),
          h('div', null, [h('button', {
            onclick: function () {
              var n = parseInt(extendDays.value, 10);
              if (!(n >= 1 && n <= 365)) return alert('Pick 1 to 365 days.');
              bulk('extend', 'Extend %n rule(s) by ' + n + ' day(s)?', { days: n });
            }
          }, ['Extend'])])
        ])
      ]));

      // ---- pull the ticked allow rules onto disk ----
      var warmOut = h('p', { class: 'hint' }, ['']);
      var cancelBtn = h('button', {
        class: 'danger',
        onclick: function () {
          // empty object matters! api() only sends content-type with a body and /_api refuses a post without one
          api('POST', '/rules/warm/cancel', {}).then(function (r) { show(r.job); }).catch(function (e) { alert(e.message); });
        }
      }, ['Stop']);
      cancelBtn.style.display = 'none';

      function show(j) {
        if (!j) return;
        cancelBtn.style.display = j.running ? '' : 'none';
        if (j.running) {
          warmOut.textContent = 'Caching ' + (j.current || '') + ' - rule ' + j.done + ' of ' + j.total +
            '. ' + j.cached + ' downloaded, ' + j.already + ' already on disk, ' + j.failed + ' failed.';
        } else if (j.finishedAt) {
          warmOut.textContent = 'Finished. ' + j.cached + ' downloaded, ' + j.already + ' already on disk, ' +
            j.failed + ' failed.' +
            (j.notes.length ? ' ' + j.notes.slice(0, 3).join(' ') : '') +
            (j.errors.length ? ' First error: ' + j.errors[0] : '');
        }
      }

      function poll() {
        if (!warmOut.isConnected) return;             // page moved on, bail
        api('GET', '/rules/warm').then(function (r) {
          show(r.job);
          if (r.job && r.job.running) setTimeout(poll, 2000);
        }).catch(function () {});
      }

      body.appendChild(h('fieldset', null, [
        h('legend', null, ['Cache the ticked rules']),
        h('p', { class: 'hint' }, [
          'Downloads the versions a rule pins to local disk now, so they can still be served ' +
          'with the upstream registry switched off. Allow rules with an exact name and exact ' +
          'versions only: a rule pinning 4.1.12 caches 4.1.12 and nothing else. For PyPI that means ' +
          'every file of the release (each platform wheel and the source archive), since there is no ' +
          'telling which one a machine will ask for, so big projects like numpy take a while. For an image it is ' +
          'the manifest, every platform image of it and all their layers, for each tag or digest the rule names. A rule for any ' +
          'version caches the current release (the latest tag, or the newest stable PyPI release), and a range like ^4.0.0 caches ' +
          'the newest version it allows. The rule itself stays as it is. An image rule with a tag pattern like 1.27.* is skipped, ' +
          'name the tags instead. Anything not cached is still fetched on demand while the upstream is reachable.'
        ]),
        h('div', null, [
          h('button', {
            onclick: function () {
              var ids = Object.keys(selected).map(Number);
              if (!ids.length) return alert('Tick a few rules first.');
              if (!confirm('Download the approved versions of ' + ids.length + ' rule(s) to disk?')) return;
              api('POST', '/rules/warm', { ids: ids })
                .then(function (r) {
                  if (r.skipped && r.skipped.length) {
                    alert('Started on ' + r.started + '. Skipped ' + r.skipped.length + ':\n\n' +
                      r.skipped.slice(0, 10).map(function (s) { return s.pattern + ': ' + s.error; }).join('\n'));
                  }
                  show(r.job);
                  poll();
                })
                .catch(function (e) { alert(e.message); });
            }
          }, ['Cache now']),
          cancelBtn
        ]),
        warmOut
      ]));

      poll();   //a job might already be running in another tab
    }

    body.appendChild(pager(d.page, d.total, d.limit, function (p) { rulesPage = p; route(); }));

    var sizePick = h('select', null, [50, 100, 500, 1000].map(function (n) {
      return h('option', { value: String(n), selected: rulesLimit === n }, [n + ' per page']);
    }));
    sizePick.addEventListener('change', function () {
      rulesLimit = parseInt(sizePick.value, 10);
      rulesPage = 1;
      route();
    });
    body.appendChild(h('div', { class: 'row' }, [h('div', null, [h('label', null, ['Rows']), sizePick])]));
  });
}

// range hints written the way each ecosystem's own client writes them
var RULE_HELP = {
  npm: {
    pattern: 'lodash, @acme/*, eslint-plugin-*',
    range: 'any version. or 1.1.1, or 1.2.*',
    paste: 'one package name per line',
    lead: 'Leave the version range empty and the rule covers every version. Fill it in and the rule only ' +
      'covers the versions that match, so the rest are not even offered to npm. It takes anything npm ' +
      'itself understands:',
    facts: [
      ['1.1.1', 'that one version and nothing else'],
      ['1.2.*', 'any 1.2 patch, so 1.2.0 through 1.2.99, but not 1.3.0'],
      ['1.x', 'anything in the 1 series'],
      ['^1.2.0', '1.2.0 and up, staying on major 1'],
      ['~1.2.0', '1.2.0 and up, staying on minor 1.2'],
      ['>=4.17.21', 'that version or newer, no upper limit'],
      ['1.2.3 || 1.4.5', 'either of two exact versions']
    ],
    names: ''
  },
  pypi: {
    pattern: 'requests, django-*, zope.*',
    range: 'any version. or 2.31.0, or >=2.31,<3',
    paste: 'one project name per line',
    lead: 'Leave the version range empty and the rule covers every release. Fill it in and the rule only ' +
      'covers the releases that match, so the rest are not even offered to pip. It takes the version ' +
      'specifiers pip itself understands, with || between alternatives:',
    facts: [
      ['2.31.0', 'that one release and nothing else'],
      ['==2.31.*', 'any 2.31 release, so 2.31.0 through 2.31.99, but not 2.32'],
      ['~=2.31.0', '2.31.0 and up, staying on 2.31'],
      ['>=2.31,<3', '2.31 and up, staying below 3'],
      ['>=2.31', 'that release or newer, no upper limit'],
      ['>=2.31,!=2.32.1', 'the same, leaving out one bad release'],
      ['2.31.0 || 2.32.3', 'either of two exact releases']
    ],
    names: 'Names are matched the way pip matches them, so Flask, flask and FLASK are one rule, and so are ' +
      'zope.interface and zope-interface. The rule is saved under the normalized name.'
  },
  oci: {
    pattern: 'nginx, bitnami/redis, acme/*',
    range: 'every tag. or latest, or 1.27.*',
    paste: 'one image name per line',
    lead: 'Leave the tags empty and the rule covers every tag of the image. Fill them in and the rule only covers ' +
      'those. A tag is a label someone can move, so a rule names tags and digests exactly, with a * where you want ' +
      'part of a tag to match anything, and || between them:',
    facts: [
      ['latest', 'whatever latest points at when someone pulls it'],
      ['1.27.3', 'that one tag'],
      ['1.27.*', 'any tag that starts with 1.27.'],
      ['sha256:...', 'one exact image, by its digest, however it is tagged'],
      ['latest || 1.27.*', 'either']
    ],
    names: 'An image the rule lets through by tag also lets through its layers and platform images. On Docker Hub, ' +
      'nginx and library/nginx are the same image and a rule on either covers both.'
  }
};

function ruleHelp(id) {
  return RULE_HELP[id] || RULE_HELP.npm;
}

function ruleForm(types, scopes) {
  scopes = scopes || { applications: [], environments: [] };
  var type = ecoSelect(types);
  var appPick = scopePick(scopes.applications, '', 'every application');
  var envPick = scopePick(scopes.environments, '', 'every environment');
  var bulkApp = scopePick(scopes.applications, '', 'every application');
  var bulkEnv = scopePick(scopes.environments, '', 'every environment');
  var hasScopes = scopes.applications.length || scopes.environments.length;
  var pattern = h('input', { type: 'text' });
  var kind = h('select', null, [h('option', { value: 'allow' }, ['allow']), h('option', { value: 'deny' }, ['deny'])]);
  var range = h('input', { type: 'text' });
  var note = h('input', { type: 'text', placeholder: 'why' });
  var priority = h('input', { type: 'number', value: '0' });
  var expires = expiryPick(null);
  var bulkExpires = expiryPick(null);
  var names = h('p', { class: 'hint' }, ['']);
  var lead = h('p', { class: 'hint' }, ['']);
  var facts = h('dl', { class: 'facts' }, []);

  var bulkType = ecoSelect(types);
  var bulk = h('textarea', {});
  var bulkKind = h('select', null, [h('option', { value: 'allow' }, ['allow']), h('option', { value: 'deny' }, ['deny'])]);
  var bulkNames = h('p', { class: 'hint' }, ['']);

  function chosen(select) {
    return select ? select.value : 'npm';
  }

  function describe() {
    var help = ruleHelp(chosen(type));
    pattern.placeholder = help.pattern;
    range.placeholder = help.range;
    lead.textContent = help.lead;
    clear(facts);
    help.facts.forEach(function (f) {
      facts.appendChild(h('dt', null, [f[0]]));
      facts.appendChild(h('dd', null, [f[1]]));
    });
    names.textContent = help.names;
    names.style.display = help.names ? '' : 'none';
  }

  function describeBulk() {
    var help = ruleHelp(chosen(bulkType));
    bulk.placeholder = help.paste;
    bulkNames.textContent = help.names;
    bulkNames.style.display = help.names ? '' : 'none';
  }

  if (type) type.addEventListener('change', describe);
  if (bulkType) bulkType.addEventListener('change', describeBulk);
  describe();
  describeBulk();

  return h('div', null, [
    h('fieldset', null, [
      h('legend', null, ['Add a rule']),
      h('div', { class: 'row' }, [
        type ? h('div', null, [h('label', null, ['Type']), type]) : null,
        h('div', null, [h('label', null, ['Pattern']), pattern]),
        h('div', null, [h('label', null, ['Kind']), kind]),
        h('div', null, [h('label', null, ['Version range']), range]),
        h('div', null, [h('label', null, ['Priority']), priority])
      ]),
      hasScopes ? h('div', { class: 'row' }, [
        h('div', null, [h('label', null, ['Only for application']), appPick]),
        h('div', null, [h('label', null, ['Only in environment']), envPick])
      ]) : null,
      hasScopes ? h('p', { class: 'hint' }, [
        'Leave both on every to cover everyone. Pick one to make the rule apply only to tokens for that application or environment, ' +
        'where it beats a rule for everyone. Requests with no token only ever get the rules for everyone.'
      ]) : null,
      h('label', null, ['Note']), note,
      expires.el,
      h('p', { class: 'hint' }, [
        'Leave Expires empty for a rule that stays. Set it for a time boxed exception: once it passes the rule ' +
        'stops counting on its own, and Extend on the list gives it more time.'
      ]),
      names,
      lead,
      facts,
      h('p', { class: 'hint' }, [
        'A deny with a range only blocks those versions, the rest of the package still comes through. ' +
        'That is how you retire a bad release without banning the package.'
      ]),
      h('button', {
        onclick: function () {
          api('POST', '/rules', {
            ecosystem: chosen(type),
            pattern: pattern.value.trim(),
            kind: kind.value,
            version_range: range.value.trim(),
            note: note.value.trim(),
            priority: priority.value,
            expires_at: expires.value(),
            application_id: appPick.value,
            environment_id: envPick.value
          }).then(route).catch(function (e) { alert(e.message); });
        }
      }, ['Save rule'])
    ]),
    h('fieldset', null, [
      h('legend', null, ['Paste a list']),
      bulkType ? h('div', { class: 'row' }, [h('div', null, [h('label', null, ['Type']), bulkType])]) : null,
      h('label', null, ['Package names, one per line']), bulk,
      bulkNames,
      h('div', { class: 'row' }, [
        h('div', null, [h('label', null, ['Add them as']), bulkKind]),
        hasScopes ? h('div', null, [h('label', null, ['Only for application']), bulkApp]) : null,
        hasScopes ? h('div', null, [h('label', null, ['Only in environment']), bulkEnv]) : null
      ]),
      bulkExpires.el,
      h('button', {
        onclick: function () {
          api('POST', '/rules/bulk', { ecosystem: chosen(bulkType), patterns: bulk.value, kind: bulkKind.value, note: 'bulk added', expires_at: bulkExpires.value(), application_id: bulkApp.value, environment_id: bulkEnv.value })
            .then(function (d) {
              if (d.skipped && d.skipped.length) {
                alert('Added ' + d.added + '. Skipped ' + d.skipped.length + ':\n\n' +
                  d.skipped.slice(0, 10).map(function (x) { return x.line + ': ' + x.error; }).join('\n'));
              }
              route();
            })
            .catch(function (e) { alert(e.message); });
        }
      }, ['Add them all'])
    ])
  ]);
}

export { expiryPick, scopeLabel, scopeLists, scopePick, viewRules };

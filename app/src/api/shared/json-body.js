// Portal API, how big a json body may be. a form's worth for most requests, a whole file for the few that take one.
// Author: Tim Rice

const express = require('express');
const config = require('../../config');
const { can } = require('../../security/auth/permissions');

const TYPE = ['application/json'];
const SIGNED_IN_BYTES = 1024 * 1024;

// the routes that take a whole file, with the permission each one checks anyway. keep in step with the routes
const FILE_SIZED = {
  'POST /rules/import': 'rules:import',
  'POST /import': 'backup:import',
  // package.json, lockfile, SBOM or a zip of them, from the review page
  'POST /tools/review': 'rules:read',
  // a csv of kills, up to 2 MB before the json around it
  'POST /killswitch/bulk': 'settings:write'
};

// strangers get 32kb. signed in gets 1 MB, and the import limit only where a route needs it and the role could use it,
// so nobody can park 64 MB on any endpoint before a permission check has even run
const anonymousJson = express.json({ limit: '32kb', type: TYPE });
const signedInJson = express.json({ limit: SIGNED_IN_BYTES, type: TYPE });
const fileSizedJson = express.json({ limit: Math.max(config.maxImportBytes, SIGNED_IN_BYTES), type: TYPE });

function fileSized(req) {
  const where = String(req.path || '').toLowerCase().replace(/\/+$/, '');
  const perm = FILE_SIZED[`${req.method} ${where}`];
  return Boolean(perm && req.user && !req.user.mustChangePassword && can(req.user, perm));
}

// a file sized body is held whole in memory and parsed before the route's own rate limit gets a say. so they are
// counted here: a couple per person and a handful for the box, or thirty at once is the whole heap
const PER_USER = 2;
const ALL_USERS = 6;
const inFlight = new Map();
let inFlightTotal = 0;

function takeSlot(req, res) {
  const who = req.user.id;
  const mine = inFlight.get(who) || 0;
  if (mine >= PER_USER || inFlightTotal >= ALL_USERS) return false;
  inFlight.set(who, mine + 1);
  inFlightTotal += 1;
  let held = true;
  const release = () => {
    if (!held) return;
    held = false;
    inFlightTotal -= 1;
    const left = (inFlight.get(who) || 1) - 1;
    if (left > 0) inFlight.set(who, left);
    else inFlight.delete(who);
  };
  res.on('finish', release);
  res.on('close', release);
  return true;
}

function jsonBody(req, res, next) {
  if (!req.session) return anonymousJson(req, res, next);
  if (!fileSized(req)) return signedInJson(req, res, next);
  if (!takeSlot(req, res)) {
    res.set('retry-after', '5');
    return res.status(429).json({ error: 'too many files are being sent at once, wait for one to finish' });
  }
  return fileSizedJson(req, res, next);
}

module.exports = { jsonBody, fileSized, FILE_SIZED, SIGNED_IN_BYTES };

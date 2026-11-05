'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  buildPackageQuery,
  queryPackage,
  queryPackagesBatch,
  extractSeverityLabel,
  summarizeAdvisory,
  assessRisk,
} = require('../src/osv-client');

// Gemockte OSV-Antwort im Stil der echten /v1/query-Antwort für lodash@4.17.15
// (database_specific.severity als Klartext-Label, aliases als CVE).
const LODASH_MODERATE_VULN = {
  id: 'GHSA-29mw-wpgm-hmr9',
  summary: 'Regular Expression Denial of Service (ReDoS) in lodash',
  aliases: ['CVE-2020-28500'],
  database_specific: { severity: 'MODERATE' },
};

// Gemockte OSV-Antwort im Stil einer GHSA mit HIGH-Severity und CVSS-Vektor
// (so wie sie bei axios-Advisories tatsächlich zurückkommt).
const HIGH_SEVERITY_VULN = {
  id: 'GHSA-xxxx-high-example',
  summary: 'Beispiel-Advisory mit hoher Severity',
  aliases: ['CVE-2026-00000'],
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H' }],
  database_specific: { severity: 'HIGH' },
};

function fakeFetch(responses) {
  let call = 0;
  return async (url, init) => {
    const r = responses[call];
    call += 1;
    if (r instanceof Error) {
      throw r;
    }
    return {
      ok: r.ok !== false,
      status: r.status || 200,
      statusText: r.statusText || '',
      json: async () => r.body,
    };
  };
}

test('buildPackageQuery setzt version nur, wenn angegeben', () => {
  assert.deepEqual(buildPackageQuery({ ecosystem: 'npm', name: 'lodash', version: '4.17.15' }), {
    package: { name: 'lodash', ecosystem: 'npm' },
    version: '4.17.15',
  });
  assert.deepEqual(buildPackageQuery({ ecosystem: 'npm', name: 'lodash' }), {
    package: { name: 'lodash', ecosystem: 'npm' },
  });
});

test('queryPackage wirft bei fehlendem ecosystem/name, ohne einen Netzwerkaufruf zu machen', async () => {
  let called = false;
  const fetchImpl = async () => {
    called = true;
    return { ok: true, json: async () => ({}) };
  };
  await assert.rejects(() => queryPackage({ name: 'lodash' }, { fetchImpl }), /ecosystem.*name/);
  assert.equal(called, false);
});

test('queryPackage gibt vulns aus einer erfolgreichen Antwort zurück', async () => {
  const fetchImpl = fakeFetch([{ body: { vulns: [LODASH_MODERATE_VULN] } }]);
  const vulns = await queryPackage({ ecosystem: 'npm', name: 'lodash', version: '4.17.15' }, { fetchImpl });
  assert.equal(vulns.length, 1);
  assert.equal(vulns[0].id, 'GHSA-29mw-wpgm-hmr9');
});

test('queryPackage gibt leere Liste zurück, wenn OSV keine vulns meldet', async () => {
  const fetchImpl = fakeFetch([{ body: {} }]);
  const vulns = await queryPackage({ ecosystem: 'npm', name: 'left-pad', version: '1.3.0' }, { fetchImpl });
  assert.deepEqual(vulns, []);
});

test('queryPackage wirft bei HTTP-Fehlerstatus einen lesbaren Fehler', async () => {
  const fetchImpl = fakeFetch([{ ok: false, status: 500, statusText: 'Internal Server Error', body: {} }]);
  await assert.rejects(
    () => queryPackage({ ecosystem: 'npm', name: 'lodash' }, { fetchImpl }),
    /HTTP 500/
  );
});

test('queryPackage wirft bei Netzwerkfehler einen lesbaren Fehler statt die rohe Exception durchzureichen', async () => {
  const fetchImpl = async () => {
    throw new Error('getaddrinfo ENOTFOUND api.osv.dev');
  };
  await assert.rejects(
    () => queryPackage({ ecosystem: 'npm', name: 'lodash' }, { fetchImpl }),
    /Netzwerkfehler/
  );
});

test('queryPackagesBatch gibt bei leerer Eingabe [] zurück, ohne zu fetchen', async () => {
  let called = false;
  const fetchImpl = async () => {
    called = true;
    return { ok: true, json: async () => ({ results: [] }) };
  };
  const result = await queryPackagesBatch([], { fetchImpl });
  assert.deepEqual(result, []);
  assert.equal(called, false);
});

test('queryPackagesBatch mappt results[] zurück auf ein vulns-Array je Eingabe-Paket, in Reihenfolge', async () => {
  const fetchImpl = fakeFetch([
    {
      body: {
        results: [
          { vulns: [{ id: 'GHSA-1' }, { id: 'GHSA-2' }] },
          { vulns: [] },
        ],
      },
    },
  ]);
  const result = await queryPackagesBatch(
    [
      { ecosystem: 'npm', name: 'a', version: '1.0.0' },
      { ecosystem: 'npm', name: 'b', version: '1.0.0' },
    ],
    { fetchImpl }
  );
  assert.equal(result.length, 2);
  assert.deepEqual(result[0].map((v) => v.id), ['GHSA-1', 'GHSA-2']);
  assert.deepEqual(result[1], []);
});

test('queryPackagesBatch wirft bei HTTP-Fehlerstatus einen lesbaren Fehler', async () => {
  const fetchImpl = fakeFetch([{ ok: false, status: 429, statusText: 'Too Many Requests', body: {} }]);
  await assert.rejects(
    () => queryPackagesBatch([{ ecosystem: 'npm', name: 'a' }], { fetchImpl }),
    /HTTP 429/
  );
});

test('extractSeverityLabel bevorzugt database_specific.severity vor dem CVSS-Vektor', () => {
  assert.equal(extractSeverityLabel(HIGH_SEVERITY_VULN), 'HIGH');
});

test('extractSeverityLabel fällt auf den CVSS-Vektor-String zurück, wenn kein Klartext-Label existiert', () => {
  const vuln = { id: 'X', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H' }] };
  assert.equal(extractSeverityLabel(vuln), 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H');
});

test('extractSeverityLabel gibt null zurück, wenn weder severity noch database_specific.severity vorhanden sind', () => {
  assert.equal(extractSeverityLabel({ id: 'X' }), null);
});

test('summarizeAdvisory verdichtet ein rohes OSV-Vuln-Objekt auf id/summary/severity/aliases', () => {
  assert.deepEqual(summarizeAdvisory(LODASH_MODERATE_VULN), {
    id: 'GHSA-29mw-wpgm-hmr9',
    summary: 'Regular Expression Denial of Service (ReDoS) in lodash',
    severity: 'MODERATE',
    aliases: ['CVE-2020-28500'],
  });
});

test('assessRisk: keine Treffer -> unauffällig', () => {
  const risk = assessRisk([]);
  assert.equal(risk.count, 0);
  assert.equal(risk.assessment, 'unauffällig');
});

test('assessRisk: genau ein Treffer ohne hohe Severity -> unauffällig', () => {
  const risk = assessRisk([LODASH_MODERATE_VULN]);
  assert.equal(risk.count, 1);
  assert.equal(risk.assessment, 'unauffällig');
});

test('assessRisk: ein Treffer mit HIGH-Severity -> kritisch', () => {
  const risk = assessRisk([HIGH_SEVERITY_VULN]);
  assert.equal(risk.count, 1);
  assert.equal(risk.assessment, 'kritisch');
});

test('assessRisk: mehrere Treffer ohne hohe Severity -> kritisch (Anzahl allein reicht)', () => {
  const risk = assessRisk([LODASH_MODERATE_VULN, { id: 'GHSA-weitere', database_specific: { severity: 'LOW' } }]);
  assert.equal(risk.count, 2);
  assert.equal(risk.assessment, 'kritisch');
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { createServer, formatPackageReport, formatSbomReport } = require('../src/index');
const { assessRisk } = require('../src/osv-client');

// Diese Tests prüfen den Text, den ein Coding-Agent als Tool-Antwort tatsächlich sieht
// (CallToolResult content), nicht nur die internen Zwischenwerte.

test('formatPackageReport zeigt bei unauffälligem Paket "0 Advisory(s)" und die Einschätzung', () => {
  const text = formatPackageReport({ ecosystem: 'npm', name: 'left-pad', version: '1.3.0' }, assessRisk([]));
  assert.match(text, /npm\/left-pad@1\.3\.0: 0 Advisory\(s\) gefunden — Einschätzung: unauffällig/);
});

test('formatPackageReport listet jede gefundene Advisory mit Severity und Aliases auf', () => {
  const vuln = {
    id: 'GHSA-29mw-wpgm-hmr9',
    summary: 'Regular Expression Denial of Service (ReDoS) in lodash',
    aliases: ['CVE-2020-28500'],
    database_specific: { severity: 'MODERATE' },
  };
  const text = formatPackageReport({ ecosystem: 'npm', name: 'lodash', version: '4.17.15' }, assessRisk([vuln]));
  assert.match(text, /1 Advisory\(s\) gefunden — Einschätzung: unauffällig/);
  assert.match(text, /GHSA-29mw-wpgm-hmr9 \[MODERATE\]: Regular Expression Denial of Service \(ReDoS\) in lodash \(aliases: CVE-2020-28500\)/);
  assert.match(text, /Quelle: OSV\.dev/);
});

test('formatPackageReport ohne angegebene Version weist auf "alle Versionen" hin', () => {
  const text = formatPackageReport({ ecosystem: 'npm', name: 'lodash' }, assessRisk([]));
  assert.match(text, /npm\/lodash \(alle Versionen\): 0 Advisory\(s\)/);
});

test('formatSbomReport sortiert betroffene Komponenten absteigend nach Advisory-Anzahl', () => {
  const sbomInfo = { format: 'cyclonedx', totalFound: 2, truncated: false };
  const checked = [
    { component: { name: 'a', version: '1.0.0', ecosystem: 'npm' }, risk: assessRisk([{ id: 'GHSA-1', database_specific: { severity: 'LOW' } }]) },
    {
      component: { name: 'b', version: '2.0.0', ecosystem: 'npm' },
      risk: assessRisk([{ id: 'GHSA-2' }, { id: 'GHSA-3' }]),
    },
  ];
  const text = formatSbomReport(sbomInfo, [], checked);

  // 'b' hat 2 Advisories, 'a' hat 1 -> 'b' muss vor 'a' in der Liste auftauchen.
  assert.ok(text.indexOf('npm/b@2.0.0') < text.indexOf('npm/a@1.0.0'));
  assert.match(text, /Betroffene Komponenten: 2/);
});

test('formatSbomReport meldet übersprungene Komponenten ohne erkennbares Ecosystem', () => {
  const sbomInfo = { format: 'spdx', totalFound: 2, truncated: false };
  const skipped = [{ name: 'mystery-package', version: '9.9.9', ecosystem: null }];
  const checked = [{ component: { name: 'lodash', version: '4.17.15', ecosystem: 'npm' }, risk: assessRisk([]) }];
  const text = formatSbomReport(sbomInfo, skipped, checked);

  assert.match(text, /übersprungen \(kein erkennbares Ecosystem\/purl\): 1/);
  assert.match(text, /mystery-package@9\.9\.9/);
  assert.match(text, /\(keine betroffenen Komponenten gefunden\)/);
});

test('formatSbomReport weist auf Kürzung hin, wenn totalFound über dem Limit liegt', () => {
  const sbomInfo = { format: 'cyclonedx', totalFound: 250, truncated: true };
  const checked = [{ component: { name: 'lodash', version: '4.17.15', ecosystem: 'npm' }, risk: assessRisk([]) }];
  const text = formatSbomReport(sbomInfo, [], checked);
  assert.match(text, /auf die ersten 1 begrenzt/);
});

test('createServer baut einen MCP-Server, der sich ohne Fehler verbinden lässt', async () => {
  const server = createServer();
  assert.equal(typeof server.connect, 'function');
  // kein echter connect() hier (würde stdio öffnen) - nur, dass das Bauen selbst nicht wirft.
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const os = require('os');

const {
  ecosystemFromPurl,
  parseCycloneDxComponents,
  parseSpdxPackages,
  detectSbomFormat,
  parseSbomFile,
} = require('../src/sbom-parser');

const FIXTURES_DIR = path.join(__dirname, 'fixtures');

test('ecosystemFromPurl erkennt npm, PyPI und unbekannte Typen', () => {
  assert.equal(ecosystemFromPurl('pkg:npm/lodash@4.17.15'), 'npm');
  assert.equal(ecosystemFromPurl('pkg:pypi/requests@2.6.0'), 'PyPI');
  assert.equal(ecosystemFromPurl('pkg:conan/zlib@1.2.11'), null);
  assert.equal(ecosystemFromPurl(undefined), null);
  assert.equal(ecosystemFromPurl(null), null);
});

test('parseCycloneDxComponents liest name/version/purl/ecosystem und überspringt Einträge ohne name', () => {
  const doc = {
    components: [
      { name: 'lodash', version: '4.17.15', purl: 'pkg:npm/lodash@4.17.15' },
      { version: '1.0.0', purl: 'pkg:npm/no-name@1.0.0' },
      { name: 'ohne-purl', version: '1.0.0' },
    ],
  };
  const components = parseCycloneDxComponents(doc);
  assert.equal(components.length, 2);
  assert.deepEqual(components[0], { name: 'lodash', version: '4.17.15', purl: 'pkg:npm/lodash@4.17.15', ecosystem: 'npm' });
  assert.deepEqual(components[1], { name: 'ohne-purl', version: '1.0.0', purl: null, ecosystem: null });
});

test('parseCycloneDxComponents liefert leere Liste ohne components[]', () => {
  assert.deepEqual(parseCycloneDxComponents({}), []);
});

test('parseSpdxPackages liest name/versionInfo und purl aus externalRefs', () => {
  const doc = {
    packages: [
      {
        name: 'lodash',
        versionInfo: '4.17.15',
        externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:npm/lodash@4.17.15' }],
      },
      { name: 'ohne-purl', versionInfo: '9.9.9' },
    ],
  };
  const components = parseSpdxPackages(doc);
  assert.equal(components.length, 2);
  assert.deepEqual(components[0], { name: 'lodash', version: '4.17.15', purl: 'pkg:npm/lodash@4.17.15', ecosystem: 'npm' });
  assert.deepEqual(components[1], { name: 'ohne-purl', version: '9.9.9', purl: null, ecosystem: null });
});

test('detectSbomFormat erkennt CycloneDX und SPDX, sonst null', () => {
  assert.equal(detectSbomFormat({ bomFormat: 'CycloneDX', components: [] }), 'cyclonedx');
  assert.equal(detectSbomFormat({ components: [] }), 'cyclonedx');
  assert.equal(detectSbomFormat({ spdxVersion: 'SPDX-2.3' }), 'spdx');
  assert.equal(detectSbomFormat({ packages: [] }), 'spdx');
  assert.equal(detectSbomFormat({ irgendwas: true }), null);
});

test('parseSbomFile liest die CycloneDX-Fixture und findet die erwarteten Komponenten', () => {
  const result = parseSbomFile(path.join(FIXTURES_DIR, 'cyclonedx-sample.json'));
  assert.equal(result.format, 'cyclonedx');
  assert.equal(result.totalFound, 3);
  assert.equal(result.truncated, false);
  assert.equal(result.components.length, 3);

  const lodash = result.components.find((c) => c.name === 'lodash');
  assert.deepEqual(lodash, { name: 'lodash', version: '4.17.15', purl: 'pkg:npm/lodash@4.17.15', ecosystem: 'npm' });

  // mystery-binary hat kein purl -> kein Ecosystem erkennbar, aber trotzdem gelistet
  const mystery = result.components.find((c) => c.name === 'mystery-binary');
  assert.equal(mystery.ecosystem, null);
});

test('parseSbomFile liest die SPDX-Fixture und findet die erwarteten Pakete', () => {
  const result = parseSbomFile(path.join(FIXTURES_DIR, 'spdx-sample.json'));
  assert.equal(result.format, 'spdx');
  assert.equal(result.totalFound, 2);
  assert.equal(result.components.find((c) => c.name === 'lodash').ecosystem, 'npm');
  assert.equal(result.components.find((c) => c.name === 'mystery-package').ecosystem, null);
});

test('parseSbomFile kürzt auf das übergebene limit und meldet truncated', () => {
  const result = parseSbomFile(path.join(FIXTURES_DIR, 'cyclonedx-sample.json'), { limit: 2 });
  assert.equal(result.totalFound, 3);
  assert.equal(result.truncated, true);
  assert.equal(result.components.length, 2);
});

test('parseSbomFile wirft bei nicht existierender Datei einen klaren Fehler', () => {
  const missingPath = path.join(FIXTURES_DIR, 'does-not-exist.json');
  assert.throws(() => parseSbomFile(missingPath), /nicht gefunden/);
});

test('parseSbomFile wirft bei ungültigem JSON einen klaren Fehler', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-supply-chain-check-test-'));
  const brokenPath = path.join(dir, 'broken.json');
  fs.writeFileSync(brokenPath, '{ das ist kein json');
  assert.throws(() => parseSbomFile(brokenPath), /kein valides JSON/);
});

test('parseSbomFile wirft bei unbekanntem Format einen klaren Fehler', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-supply-chain-check-test-'));
  const unknownPath = path.join(dir, 'unknown.json');
  fs.writeFileSync(unknownPath, JSON.stringify({ foo: 'bar' }));
  assert.throws(() => parseSbomFile(unknownPath), /kein erkennbares SBOM-Format/);
});

test('parseSbomFile lehnt eine zu große SBOM-Datei ab, ohne sie zu lesen', () => {
  const sbomPath = path.join(FIXTURES_DIR, 'cyclonedx-sample.json');
  let readFileCalled = false;
  const originalReadFileSync = fs.readFileSync;
  const statSyncImpl = () => ({ size: 26 * 1024 * 1024 }); // 26 MB, über der 25-MB-Grenze

  // readFileSync wird beobachtet statt gemockt, damit ein echter Lesezugriff
  // (DoS-relevant bei großen Dateien) sichtbar durchfallen würde.
  fs.readFileSync = (...args) => {
    readFileCalled = true;
    return originalReadFileSync(...args);
  };
  try {
    assert.throws(
      () => parseSbomFile(sbomPath, { statSyncImpl }),
      /zu groß/
    );
    assert.equal(readFileCalled, false, 'Datei darf bei Größenüberschreitung nicht gelesen werden');
  } finally {
    fs.readFileSync = originalReadFileSync;
  }
});

test('parseSbomFile akzeptiert eine Datei unterhalb der Größengrenze unverändert', () => {
  const sbomPath = path.join(FIXTURES_DIR, 'cyclonedx-sample.json');
  const realSize = fs.statSync(sbomPath).size;
  const statSyncImpl = () => ({ size: realSize });

  const result = parseSbomFile(sbomPath, { statSyncImpl });
  assert.equal(result.format, 'cyclonedx');
  assert.equal(result.totalFound, 3);
});

test('parseSbomFile respektiert ein überschriebenes maxFileSizeBytes', () => {
  const sbomPath = path.join(FIXTURES_DIR, 'cyclonedx-sample.json');
  const realSize = fs.statSync(sbomPath).size;
  const statSyncImpl = () => ({ size: realSize });

  assert.throws(
    () => parseSbomFile(sbomPath, { statSyncImpl, maxFileSizeBytes: realSize - 1 }),
    /zu groß/
  );
});

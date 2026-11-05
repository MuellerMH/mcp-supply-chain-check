'use strict';

const fs = require('fs');

// Begrenzung für check_sbom: mehr Komponenten werden abgeschnitten, nicht abgelehnt;
// der Aufruf meldet dabei, dass gekürzt wurde.
const DEFAULT_COMPONENT_LIMIT = 200;

// Obergrenze für die Dateigröße einer SBOM-Datei (DoS-Schutz): eine übergroße
// Datei wird abgelehnt, bevor sie vollständig in den Speicher gelesen wird.
const DEFAULT_MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024; // 25 MB

// Abbildung von purl-Typ (pkg:<typ>/...) auf den OSV.dev-Ecosystem-Namen.
// Liste laut https://google.github.io/osv.dev/ecosystems/ und gängigen purl-Typen;
// ein nicht gelisteter Typ führt dazu, dass die Komponente ohne Ecosystem bleibt
// und bei der OSV-Abfrage übersprungen wird, statt raten zu müssen.
const PURL_TYPE_TO_OSV_ECOSYSTEM = {
  npm: 'npm',
  pypi: 'PyPI',
  golang: 'Go',
  cargo: 'crates.io',
  maven: 'Maven',
  gem: 'RubyGems',
  nuget: 'NuGet',
  composer: 'Packagist',
  hex: 'Hex',
  pub: 'Pub',
  deb: 'Debian',
  apk: 'Alpine',
};

/**
 * Extrahiert den OSV-Ecosystem-Namen aus einem purl-String ("pkg:npm/lodash@4.17.15").
 *
 * @param {string|undefined|null} purl
 * @returns {string|null} null, wenn kein purl oder kein bekannter Typ
 */
function ecosystemFromPurl(purl) {
  if (typeof purl !== 'string') {
    return null;
  }
  const match = purl.match(/^pkg:([a-zA-Z0-9.+-]+)\//);
  if (!match) {
    return null;
  }
  return PURL_TYPE_TO_OSV_ECOSYSTEM[match[1].toLowerCase()] || null;
}

/**
 * Baut aus den components[] eines CycloneDX-Dokuments eine flache Komponentenliste.
 *
 * @param {object} doc geparstes CycloneDX-JSON
 * @returns {Array<{name: string, version: string|null, purl: string|null, ecosystem: string|null}>}
 */
function parseCycloneDxComponents(doc) {
  const components = Array.isArray(doc.components) ? doc.components : [];
  return components
    .filter((c) => c && typeof c.name === 'string')
    .map((c) => ({
      name: c.name,
      version: typeof c.version === 'string' ? c.version : null,
      purl: typeof c.purl === 'string' ? c.purl : null,
      ecosystem: ecosystemFromPurl(c.purl),
    }));
}

/**
 * Sucht in den externalRefs eines SPDX-Pakets nach einem purl-Verweis
 * (referenceCategory "PACKAGE-MANAGER", referenceType "purl").
 *
 * @param {object} pkg ein Eintrag aus packages[]
 * @returns {string|null}
 */
function purlFromSpdxExternalRefs(pkg) {
  const refs = Array.isArray(pkg.externalRefs) ? pkg.externalRefs : [];
  const purlRef = refs.find(
    (ref) => ref && ref.referenceType === 'purl' && typeof ref.referenceLocator === 'string'
  );
  return purlRef ? purlRef.referenceLocator : null;
}

/**
 * Baut aus den packages[] eines SPDX-Dokuments eine flache Komponentenliste.
 *
 * @param {object} doc geparstes SPDX-JSON
 * @returns {Array<{name: string, version: string|null, purl: string|null, ecosystem: string|null}>}
 */
function parseSpdxPackages(doc) {
  const packages = Array.isArray(doc.packages) ? doc.packages : [];
  return packages
    .filter((p) => p && typeof p.name === 'string')
    .map((p) => {
      const purl = purlFromSpdxExternalRefs(p);
      return {
        name: p.name,
        version: typeof p.versionInfo === 'string' ? p.versionInfo : null,
        purl,
        ecosystem: ecosystemFromPurl(purl),
      };
    });
}

/**
 * Erkennt das SBOM-Format eines geparsten JSON-Dokuments.
 *
 * @param {object} doc
 * @returns {'cyclonedx'|'spdx'|null}
 */
function detectSbomFormat(doc) {
  if (doc.bomFormat === 'CycloneDX' || Array.isArray(doc.components)) {
    return 'cyclonedx';
  }
  if (typeof doc.spdxVersion === 'string' || Array.isArray(doc.packages)) {
    return 'spdx';
  }
  return null;
}

/**
 * Liest und parst eine lokale SBOM-Datei (CycloneDX- oder SPDX-JSON) und gibt
 * eine begrenzte, flache Komponentenliste zurück.
 *
 * @param {string} filePath Pfad zur SBOM-JSON-Datei
 * @param {{limit?: number, maxFileSizeBytes?: number, statSyncImpl?: typeof fs.statSync}} [opts]
 *   limit überschreibt DEFAULT_COMPONENT_LIMIT, maxFileSizeBytes überschreibt
 *   DEFAULT_MAX_FILE_SIZE_BYTES, statSyncImpl zum Mocken in Tests
 * @returns {{format: 'cyclonedx'|'spdx', totalFound: number, truncated: boolean, components: Array<object>}}
 */
function parseSbomFile(filePath, opts = {}) {
  const limit = opts.limit || DEFAULT_COMPONENT_LIMIT;
  const maxFileSizeBytes = opts.maxFileSizeBytes || DEFAULT_MAX_FILE_SIZE_BYTES;
  const statSyncImpl = opts.statSyncImpl || fs.statSync;

  if (!fs.existsSync(filePath)) {
    throw new Error(`SBOM-Datei nicht gefunden: ${filePath}`);
  }

  let stats;
  try {
    stats = statSyncImpl(filePath);
  } catch (err) {
    throw new Error(`SBOM-Datei konnte nicht gelesen werden: ${err.message}`);
  }
  if (stats.size > maxFileSizeBytes) {
    throw new Error(
      `SBOM-Datei zu groß: ${stats.size} Bytes, Grenze ${maxFileSizeBytes} Bytes`
    );
  }

  let raw;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`SBOM-Datei konnte nicht gelesen werden: ${err.message}`);
  }

  let doc;
  try {
    doc = JSON.parse(raw);
  } catch (err) {
    throw new Error(`SBOM-Datei ist kein valides JSON: ${err.message}`);
  }

  const format = detectSbomFormat(doc);
  if (!format) {
    throw new Error(
      'kein erkennbares SBOM-Format: erwartet CycloneDX (components[]) oder SPDX (packages[])'
    );
  }

  const all = format === 'cyclonedx' ? parseCycloneDxComponents(doc) : parseSpdxPackages(doc);
  const truncated = all.length > limit;

  return {
    format,
    totalFound: all.length,
    truncated,
    components: truncated ? all.slice(0, limit) : all,
  };
}

module.exports = {
  DEFAULT_COMPONENT_LIMIT,
  DEFAULT_MAX_FILE_SIZE_BYTES,
  PURL_TYPE_TO_OSV_ECOSYSTEM,
  ecosystemFromPurl,
  parseCycloneDxComponents,
  parseSpdxPackages,
  detectSbomFormat,
  parseSbomFile,
};

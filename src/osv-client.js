'use strict';

// Client für die öffentliche OSV.dev-API (https://osv.dev), kein API-Key nötig.
// Dokumentation: https://google.github.io/osv.dev/post-v1-query/ und
// https://google.github.io/osv.dev/post-v1-querybatch/

const OSV_QUERY_URL = 'https://api.osv.dev/v1/query';
const OSV_QUERYBATCH_URL = 'https://api.osv.dev/v1/querybatch';

// Severity-Labels, die als "hoch" gelten (aus database_specific.severity, von GHSA
// übernommen; HIGH/CRITICAL sind die einzigen beiden Stufen über MODERATE/LOW).
const HIGH_SEVERITY_LABELS = new Set(['HIGH', 'CRITICAL']);

/**
 * Baut den package-Teil einer OSV-Query aus {ecosystem, name, version}.
 * version ist optional; ohne version liefert OSV alle bekannten Advisories
 * des Pakets über alle Versionen hinweg.
 *
 * @param {{ecosystem: string, name: string, version?: string}} pkg
 * @returns {object}
 */
function buildPackageQuery({ ecosystem, name, version }) {
  const query = { package: { name, ecosystem } };
  if (version) {
    query.version = version;
  }
  return query;
}

/**
 * Fragt POST /v1/query für ein einzelnes Paket ab.
 *
 * @param {{ecosystem: string, name: string, version?: string}} pkg
 * @param {{fetchImpl?: typeof fetch}} [opts] fetchImpl zum Mocken in Tests
 * @returns {Promise<Array<object>>} rohe OSV-Vuln-Objekte (leer, wenn keine Treffer)
 */
async function queryPackage({ ecosystem, name, version }, opts = {}) {
  const fetchImpl = opts.fetchImpl || fetch;

  if (!ecosystem || !name) {
    throw new Error('check_package benötigt mindestens "ecosystem" und "name"');
  }

  let response;
  try {
    response = await fetchImpl(OSV_QUERY_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(buildPackageQuery({ ecosystem, name, version })),
    });
  } catch (err) {
    throw new Error(`OSV-Abfrage fehlgeschlagen (Netzwerkfehler): ${err.message}`);
  }

  if (!response.ok) {
    throw new Error(`OSV-Abfrage fehlgeschlagen: HTTP ${response.status} ${response.statusText || ''}`.trim());
  }

  const body = await response.json();
  return body.vulns || [];
}

/**
 * Fragt POST /v1/querybatch für mehrere Pakete gleichzeitig ab.
 * Die Antwort je Paket enthält laut OSV-Doku nur minimale Felder (id, modified),
 * keine summary/severity/aliases — für Batch-Zwecke reicht das, um Treffer je
 * Komponente zu zählen; Details holt check_package für ein einzelnes Paket nach.
 *
 * @param {Array<{ecosystem: string, name: string, version?: string}>} packages
 * @param {{fetchImpl?: typeof fetch}} [opts]
 * @returns {Promise<Array<Array<{id: string, modified?: string}>>>} ein vulns-Array pro Eingabe-Paket, in derselben Reihenfolge
 */
async function queryPackagesBatch(packages, opts = {}) {
  const fetchImpl = opts.fetchImpl || fetch;

  if (!Array.isArray(packages) || packages.length === 0) {
    return [];
  }

  let response;
  try {
    response = await fetchImpl(OSV_QUERYBATCH_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: packages.map(buildPackageQuery) }),
    });
  } catch (err) {
    throw new Error(`OSV-Batch-Abfrage fehlgeschlagen (Netzwerkfehler): ${err.message}`);
  }

  if (!response.ok) {
    throw new Error(`OSV-Batch-Abfrage fehlgeschlagen: HTTP ${response.status} ${response.statusText || ''}`.trim());
  }

  const body = await response.json();
  const results = body.results || [];
  return results.map((r) => r.vulns || []);
}

/**
 * Liest ein Klartext-Severity-Label aus einem OSV-Vuln-Objekt, falls vorhanden.
 * GHSA-basierte Advisories tragen das unter database_specific.severity
 * (LOW/MODERATE/HIGH/CRITICAL). Ein top-level severity-Array (CVSS-Vektor-Strings
 * wie "CVSS:3.1/AV:N/...") wird roh zurückgegeben, falls kein Klartext-Label existiert.
 *
 * @param {object} vuln rohes OSV-Vuln-Objekt
 * @returns {string|null}
 */
function extractSeverityLabel(vuln) {
  if (vuln.database_specific && typeof vuln.database_specific.severity === 'string') {
    return vuln.database_specific.severity;
  }
  if (Array.isArray(vuln.severity) && vuln.severity.length > 0 && vuln.severity[0].score) {
    return vuln.severity[0].score;
  }
  return null;
}

/**
 * Verdichtet ein rohes OSV-Vuln-Objekt auf die Felder, die check_package zurückgibt.
 *
 * @param {object} vuln
 * @returns {{id: string, summary: string|null, severity: string|null, aliases: Array<string>}}
 */
function summarizeAdvisory(vuln) {
  return {
    id: vuln.id,
    summary: vuln.summary || null,
    severity: extractSeverityLabel(vuln),
    aliases: Array.isArray(vuln.aliases) ? vuln.aliases : [],
  };
}

/**
 * Bewertet eine Liste roher OSV-Vuln-Objekte für check_package: "kritisch", wenn
 * mindestens ein Treffer HIGH/CRITICAL eingestuft ist oder mehr als ein Treffer
 * vorliegt, sonst "unauffällig" (auch bei genau einem Treffer ohne hohe Severity).
 *
 * @param {Array<object>} vulns rohe OSV-Vuln-Objekte
 * @returns {{count: number, advisories: Array<object>, assessment: 'kritisch'|'unauffällig'}}
 */
function assessRisk(vulns) {
  const advisories = vulns.map(summarizeAdvisory);
  const hasHighSeverity = advisories.some(
    (a) => typeof a.severity === 'string' && HIGH_SEVERITY_LABELS.has(a.severity.toUpperCase())
  );
  const assessment = hasHighSeverity || advisories.length > 1 ? 'kritisch' : 'unauffällig';

  return { count: advisories.length, advisories, assessment };
}

module.exports = {
  OSV_QUERY_URL,
  OSV_QUERYBATCH_URL,
  HIGH_SEVERITY_LABELS,
  buildPackageQuery,
  queryPackage,
  queryPackagesBatch,
  extractSeverityLabel,
  summarizeAdvisory,
  assessRisk,
};

#!/usr/bin/env node
'use strict';

// MCP-Server, der Coding-Agenten zwei Supply-Chain-Sicherheitschecks gegen
// OSV.dev (https://osv.dev) als Tools bereitstellt: check_package für ein
// einzelnes Paket, check_sbom für eine lokale CycloneDX- oder SPDX-SBOM-Datei.
// Transport: stdio (für z. B. `claude mcp add ...`).

const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const { z } = require('zod');

const { queryPackage, queryPackagesBatch, assessRisk } = require('./osv-client');
const { parseSbomFile } = require('./sbom-parser');

const SERVER_NAME = 'mcp-supply-chain-check';
const SERVER_VERSION = '0.1.0';

/**
 * Baut den Text-Content einer check_package-Antwort aus Paketangabe und
 * Risiko-Einschätzung (count/advisories/assessment aus assessRisk).
 *
 * @param {{ecosystem: string, name: string, version?: string}} pkg
 * @param {{count: number, advisories: Array<object>, assessment: string}} risk
 * @returns {string}
 */
function formatPackageReport(pkg, risk) {
  const label = `${pkg.ecosystem}/${pkg.name}${pkg.version ? `@${pkg.version}` : ' (alle Versionen)'}`;
  const lines = [`${label}: ${risk.count} Advisory(s) gefunden — Einschätzung: ${risk.assessment}`];

  for (const advisory of risk.advisories) {
    const severity = advisory.severity ? ` [${advisory.severity}]` : '';
    const aliases = advisory.aliases.length ? ` (aliases: ${advisory.aliases.join(', ')})` : '';
    lines.push(`- ${advisory.id}${severity}: ${advisory.summary || '(keine Zusammenfassung verfügbar)'}${aliases}`);
  }

  lines.push('', 'Quelle: OSV.dev (https://osv.dev), Daten lizenziert unter CC-BY 4.0.');
  lines.push('```json', JSON.stringify({ package: pkg, ...risk }, null, 2), '```');
  return lines.join('\n');
}

/**
 * Baut den Text-Content einer check_sbom-Antwort aus den komponentenweisen
 * Risiko-Einschätzungen, absteigend nach Advisory-Anzahl sortiert.
 *
 * @param {{format: string, totalFound: number, truncated: boolean}} sbomInfo
 * @param {Array<object>} skipped Komponenten ohne erkennbares Ecosystem
 * @param {Array<{component: object, risk: object}>} checked geprüfte Komponenten mit Risiko
 * @returns {string}
 */
function formatSbomReport(sbomInfo, skipped, checked) {
  const affected = checked.filter((c) => c.risk.count > 0).sort((a, b) => b.risk.count - a.risk.count);

  const lines = [
    `SBOM-Format: ${sbomInfo.format === 'cyclonedx' ? 'CycloneDX' : 'SPDX'}`,
    `Komponenten gefunden: ${sbomInfo.totalFound}${sbomInfo.truncated ? ` (auf die ersten ${checked.length + skipped.length} begrenzt)` : ''}`,
    `Geprüft: ${checked.length}, übersprungen (kein erkennbares Ecosystem/purl): ${skipped.length}`,
    `Betroffene Komponenten: ${affected.length}`,
    '',
  ];

  for (const { component, risk } of affected) {
    const label = `${component.ecosystem}/${component.name}${component.version ? `@${component.version}` : ''}`;
    lines.push(`- ${label}: ${risk.count} Advisory(s), Einschätzung: ${risk.assessment} (${risk.advisories.map((a) => a.id).join(', ')})`);
  }

  if (affected.length === 0) {
    lines.push('(keine betroffenen Komponenten gefunden)');
  }

  if (skipped.length > 0) {
    lines.push('', 'Übersprungen (kein npm/PyPI/Go/... purl erkennbar):');
    for (const component of skipped) {
      lines.push(`- ${component.name}${component.version ? `@${component.version}` : ''}`);
    }
  }

  lines.push('', 'Quelle: OSV.dev (https://osv.dev), Daten lizenziert unter CC-BY 4.0.');
  lines.push(
    '```json',
    JSON.stringify(
      {
        format: sbomInfo.format,
        totalFound: sbomInfo.totalFound,
        truncated: sbomInfo.truncated,
        skippedCount: skipped.length,
        affected: affected.map(({ component, risk }) => ({ component, ...risk })),
      },
      null,
      2
    ),
    '```'
  );
  return lines.join('\n');
}

/**
 * Erstellt den MCP-Server und registriert check_package und check_sbom.
 * Ausgelagert aus main(), damit Tests den Server ohne stdio-Transport bauen können.
 *
 * @returns {McpServer}
 */
function createServer() {
  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });

  server.registerTool(
    'check_package',
    {
      title: 'Supply-Chain-Check für ein Paket',
      description:
        'Prüft ein einzelnes Paket (Ecosystem, Name, optional Version) gegen die öffentliche ' +
        'OSV.dev-Advisory-Datenbank und gibt gefundene Advisories mit einer Kurz-Einschätzung zurück.',
      inputSchema: {
        ecosystem: z
          .string()
          .min(1)
          .describe('OSV.dev-Ecosystem-Name, z. B. "npm", "PyPI", "Go", "crates.io"'),
        name: z.string().min(1).describe('Paketname'),
        version: z
          .string()
          .min(1)
          .optional()
          .describe('Paketversion (optional); ohne Angabe werden alle bekannten Advisories des Pakets gemeldet'),
      },
    },
    async ({ ecosystem, name, version }) => {
      try {
        const vulns = await queryPackage({ ecosystem, name, version });
        const risk = assessRisk(vulns);
        return { content: [{ type: 'text', text: formatPackageReport({ ecosystem, name, version }, risk) }] };
      } catch (err) {
        return { content: [{ type: 'text', text: `Fehler bei check_package: ${err.message}` }], isError: true };
      }
    }
  );

  server.registerTool(
    'check_sbom',
    {
      title: 'Supply-Chain-Check für eine SBOM-Datei',
      description:
        'Liest eine lokale CycloneDX- oder SPDX-JSON-SBOM-Datei, prüft alle enthaltenen Komponenten ' +
        '(max. 200, Hinweis bei Kürzung) in einer Batch-Abfrage gegen OSV.dev und gibt eine nach ' +
        'Advisory-Anzahl sortierte Liste betroffener Komponenten zurück.',
      inputSchema: {
        path: z.string().min(1).describe('Pfad zu einer lokalen CycloneDX- oder SPDX-JSON-Datei'),
      },
    },
    async ({ path: sbomPath }) => {
      let sbom;
      try {
        sbom = parseSbomFile(sbomPath);
      } catch (err) {
        return { content: [{ type: 'text', text: `Fehler bei check_sbom: ${err.message}` }], isError: true };
      }

      const skipped = sbom.components.filter((c) => !c.ecosystem || !c.name);
      const queryable = sbom.components.filter((c) => c.ecosystem && c.name);

      try {
        const batchResults = await queryPackagesBatch(queryable);
        const checked = queryable.map((component, i) => ({
          component,
          risk: assessRisk(batchResults[i] || []),
        }));
        return { content: [{ type: 'text', text: formatSbomReport(sbom, skipped, checked) }] };
      } catch (err) {
        return { content: [{ type: 'text', text: `Fehler bei check_sbom: ${err.message}` }], isError: true };
      }
    }
  );

  return server;
}

/**
 * Startet den Server auf stdio. Läuft, bis stdin geschlossen wird.
 */
async function main() {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`${SERVER_NAME}: Serverstart fehlgeschlagen: ${err.message}`);
    process.exit(1);
  });
}

module.exports = { createServer, formatPackageReport, formatSbomReport, main };

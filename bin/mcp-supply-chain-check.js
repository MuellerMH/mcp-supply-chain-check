#!/usr/bin/env node
'use strict';

// Eigener Aufruf nötig: `require('../src/index.js')` allein startet den Server
// nicht, weil `require.main === module` innerhalb von src/index.js dann false
// ist (require.main ist dieses bin-Skript, nicht src/index.js selbst).
require('../src/index.js')
  .main()
  .catch((err) => {
    console.error(`mcp-supply-chain-check: Serverstart fehlgeschlagen: ${err.message}`);
    process.exit(1);
  });

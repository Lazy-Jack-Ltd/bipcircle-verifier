#!/usr/bin/env node
/**
 * bipcircle-verify-audit: the second command of this package. Checks a BIPCircle audit chain export or signed evidence pack offline,
 * with a public key you give it (REQ-AUDEXP-007, D-870). All of it is in src/audit/; this file only starts it.
 */

'use strict';

import { main } from '../src/audit/verifyAuditExport.js';

process.exitCode = await main(process.argv.slice(2));

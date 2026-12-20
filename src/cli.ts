#!/usr/bin/env node
import { schemaVersion } from './index.js';

process.stderr.write(`artifactpilot scaffold schemaVersion=${schemaVersion}\n`);
process.exitCode = 2;

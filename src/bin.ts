#!/usr/bin/env node
// The command. Everything it does is in cli.ts, which the tests call directly.
import { run } from "./cli.ts";

process.exitCode = run(process.argv.slice(2));

import type { Rule } from '../../types.js';
import { binariesRule } from './binaries.js';
import { credentialsRule } from './credentials.js';
import { deceptionRule } from './deception.js';
import { evasionRule } from './evasion.js';
import { forkDriftRule } from './fork-drift.js';
import { installHooksRule } from './install-hooks.js';
import { networkRule } from './network.js';
import { obfuscationRule } from './obfuscation.js';
import { reconstructRule } from './reconstruct.js';
import { typosquatRule } from './typosquat.js';
import { workflowRule } from './workflow.js';

/** Add a rule by importing it and appending it here. */
export const rules: Rule[] = [
  credentialsRule,
  networkRule,
  obfuscationRule,
  reconstructRule,
  evasionRule,
  installHooksRule,
  binariesRule,
  deceptionRule,
  typosquatRule,
  forkDriftRule,
  workflowRule,
];

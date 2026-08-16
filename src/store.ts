import { randomUUID } from 'node:crypto';
import type { FileDoc, Invoice, Org, Project, User } from './types.js';

/**
 * In-memory store. Deliberately NOT a database: keeps the demo target
 * deterministic, restart-clean (no staging DB pollution) and dependency-free.
 */
export interface Store {
  users: Map<string, User>;
  orgs: Map<string, Org>;
  projects: Map<string, Project>;
  files: Map<string, FileDoc>;
  invoices: Map<string, Invoice>;
}

export function createStore(): Store {
  return {
    users: new Map(),
    orgs: new Map(),
    projects: new Map(),
    files: new Map(),
    invoices: new Map(),
  };
}

export function newId(): string {
  return randomUUID();
}

export const DEFAULT_STORE = createStore();

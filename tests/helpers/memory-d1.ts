/**
 * D1-compatible wrapper around better-sqlite3 for unit/integration tests.
 */
import Database from 'better-sqlite3';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));

class MemoryD1PreparedStatement {
  constructor(
    private readonly db: Database.Database,
    private readonly sql: string,
    private readonly params: unknown[] = []
  ) {}

  bind(...values: unknown[]): D1PreparedStatement {
    return new MemoryD1PreparedStatement(this.db, this.sql, values) as unknown as D1PreparedStatement;
  }

  async first<T = unknown>(colName?: string): Promise<T | null> {
    const stmt = this.db.prepare(this.sql);
    const row = stmt.get(...this.params) as Record<string, unknown> | undefined;
    if (!row) {
      return null;
    }
    if (colName) {
      return (row[colName] as T) ?? null;
    }
    return row as T;
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const stmt = this.db.prepare(this.sql);
    if (/\breturning\b/i.test(this.sql)) {
      const results = stmt.all(...this.params) as T[];
      return {
        success: true,
        meta: {
          duration: 0,
          size_after: 0,
          rows_read: results.length,
          rows_written: results.length,
          last_row_id: 0,
          changed_db: results.length > 0,
          changes: results.length
        } as D1Meta & Record<string, unknown>,
        results
      };
    }
    const info = stmt.run(...this.params);
    return {
      success: true,
      meta: {
        duration: 0,
        size_after: 0,
        rows_read: info.changes,
        rows_written: info.changes,
        last_row_id: Number(info.lastInsertRowid),
        changed_db: info.changes > 0,
        changes: info.changes
      } as D1Meta & Record<string, unknown>,
      results: []
    };
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const stmt = this.db.prepare(this.sql);
    const results = stmt.all(...this.params) as T[];
    return {
      success: true,
      meta: {
        duration: 0,
        size_after: 0,
        rows_read: results.length,
        rows_written: 0,
        last_row_id: 0,
        changed_db: false,
        changes: 0
      } as D1Meta & Record<string, unknown>,
      results
    };
  }

  async raw<T = unknown[]>(options?: { columnNames?: boolean }): Promise<T[] | [string[], ...T[]]> {
    const stmt = this.db.prepare(this.sql);
    const rows = stmt.raw().all(...this.params) as T[];
    if (options?.columnNames) {
      return [stmt.columns().map((c) => c.name), ...rows] as [string[], ...T[]];
    }
    return rows;
  }
}

export class MemoryD1Database {
  readonly sqlite: Database.Database;

  constructor(sqlite?: Database.Database) {
    this.sqlite = sqlite ?? new Database(':memory:');
    this.sqlite.pragma('journal_mode = WAL');
    // Enforce FK constraints like Cloudflare D1 (SQLite defaults to OFF).
    this.sqlite.pragma('foreign_keys = ON');
  }

  prepare(query: string): D1PreparedStatement {
    return new MemoryD1PreparedStatement(this.sqlite, query) as unknown as D1PreparedStatement;
  }

  async dump(): Promise<ArrayBuffer> {
    return new ArrayBuffer(0);
  }

  async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
    const out: D1Result<T>[] = [];
    for (const s of statements) {
      out.push(await s.run<T>());
    }
    return out;
  }

  async exec(query: string): Promise<D1ExecResult> {
    this.sqlite.exec(query);
    return { count: 0, duration: 0 };
  }

  withSession(_constraintOrBookmark?: string | D1SessionConstraint | D1SessionBookmark): D1DatabaseSession {
    return this as unknown as D1DatabaseSession;
  }
}

/** Apply all migrations to a MemoryD1Database. */
export function applyOauthMigration(db: MemoryD1Database): void {
  const dir = resolve(__dirname, '../../migrations');
  for (const file of readdirSync(dir).sort()) {
    db.sqlite.exec(readFileSync(resolve(dir, file), 'utf8'));
  }
}

export function createTestAuthDb(): MemoryD1Database & D1Database {
  const db = new MemoryD1Database();
  applyOauthMigration(db);
  return db as MemoryD1Database & D1Database;
}

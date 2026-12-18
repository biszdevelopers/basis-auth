import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";

export interface DatabaseOptions {
  poolMax?: number;
  idleTimeoutMs?: number;
  connectionTimeoutMs?: number;
  statementTimeoutMs?: number;
}

export function createDatabase(databaseUrl: string, options: DatabaseOptions = {}) {
  const statementTimeoutMs = options.statementTimeoutMs ??
    (Number(process.env.DATABASE_STATEMENT_TIMEOUT_MS) || 0);
  const pool = new Pool({
    connectionString: databaseUrl,
    max: options.poolMax ?? (Number(process.env.DATABASE_POOL_MAX) || 10),
    idleTimeoutMillis: options.idleTimeoutMs ??
      (Number(process.env.DATABASE_POOL_IDLE_TIMEOUT_MS) || 10_000),
    connectionTimeoutMillis: options.connectionTimeoutMs ??
      (Number(process.env.DATABASE_CONNECTION_TIMEOUT_MS) || 5_000),
    allowExitOnIdle: process.env.NODE_ENV === "production",
    ...(statementTimeoutMs > 0
      ? { options: `-c statement_timeout=${Math.floor(statementTimeoutMs)}` }
      : {}),
  });
  return {
    pool,
    db: drizzle({ client: pool }),
  };
}

export type Database = ReturnType<typeof createDatabase>["db"];

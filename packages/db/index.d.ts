// Types for @haystash/db (docs/db/SPEC.md §8).

/** Every error has a stable `code`. `status` is the HTTP status, or 0 if found on this device. */
export interface ErrorInfo {
  code: string;
  message: string;
  status: number;
}

/** Thrown by `createClient` and the `auth` methods. Queries never throw; they return `error`. */
export class HaystashError extends Error implements ErrorInfo {
  name: 'HaystashError';
  code: string;
  status: number;
}

/** What every query resolves to. Exactly one of `data` and `error` is set. */
export type Result<T> = { data: T; error: null } | { data: null; error: ErrorInfo };

export type Row = Record<string, unknown>;

/**
 * Where this device keeps its own factors and the list of locked columns it has seen.
 * Values are strings. A storage you supply receives them as they are, so protect it.
 */
export interface Storage {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface ClientOptions {
  /** `"table.column"` that must be locked: the client refuses to run otherwise. */
  pinned?: string[];
  /** The Key Gate's signing key, if the app pins it. Otherwise the first key seen is kept. */
  gateKey?: string;
  /** Default: encrypted IndexedDB in a browser, memory (nothing kept) elsewhere. */
  storage?: Storage;
  /** Default: the global `fetch`. */
  fetch?: typeof fetch;
  /** The name other devices see when this one asks for approval. */
  deviceName?: string;
}

export interface User {
  id: string;
  email: string;
}

export interface PendingDevice {
  id: string;
  name: string;
  created: number;
}

export type SignInResult =
  | {
      status: 'signed_in';
      user: User;
      /** Present the first time an imported user signs in. Show it to the user once. */
      recoveryCode?: string;
    }
  | {
      /** The password was right, but this device has not been used with the account before. */
      status: 'new_device';
      user: User;
      /**
       * Ask a signed-in device to approve this one. Show `code` here; the user types it on the
       * other device. `done` resolves to the user once approved.
       */
      requestApproval(): Promise<{ code: string; done: Promise<User> }>;
      /** Enroll this device with the recovery code. */
      recover(recoveryCode: string): Promise<User>;
    };

export interface Auth {
  /** Creates the account and its keys on this device. Show `recoveryCode` to the user once. */
  signUp(credentials: { email: string; password: string; name?: string }): Promise<{ user: User; recoveryCode: string }>;
  signIn(credentials: { email: string; password: string }): Promise<SignInResult>;
  /** Forgets the keys on this device and ends the session. The device stays enrolled. */
  signOut(): Promise<void>;
  /** The signed-in user, or null. */
  readonly user: User | null;
  /** Called with the user (or null) on every sign-in and sign-out. Returns an unsubscribe. */
  onChange(fn: (user: User | null) => void): () => void;
  /** Devices waiting for approval. Their codes are not listed: the user types them. */
  pendingDevices(): Promise<PendingDevice[]>;
  approveDevice(id: string, code: string): Promise<void>;
  /** Needs the password. Returns the new code; the old one stops working. */
  newRecoveryCode(password: string): Promise<string>;
}

/**
 * A query on one table: chain, then `await` for `{ data, error }`. Filters and ordering on a
 * locked column fail with `locked_column` before any request.
 */
export interface Query<T = Row[]> extends PromiseLike<Result<T>> {
  /** `'*'` (default), `'id,title'` or `['id', 'title']`. Reads only; writes return whole rows. */
  select(columns?: string | string[]): Query<T>;
  /** One row or an array (up to 1000). Resolves to the inserted rows. */
  insert(rows: Row | Row[]): Query<Row[]>;
  /** Needs a filter. Resolves to the changed rows. */
  update(values: Row): Query<Row[]>;
  /** Needs a filter. Resolves to the deleted rows. */
  delete(): Query<Row[]>;
  eq(column: string, value: unknown): Query<T>;
  neq(column: string, value: unknown): Query<T>;
  gt(column: string, value: unknown): Query<T>;
  gte(column: string, value: unknown): Query<T>;
  lt(column: string, value: unknown): Query<T>;
  lte(column: string, value: unknown): Query<T>;
  like(column: string, pattern: string): Query<T>;
  ilike(column: string, pattern: string): Query<T>;
  /** Values may not contain commas or parentheses. */
  in(column: string, values: readonly unknown[]): Query<T>;
  is(column: string, value: null | 'not null'): Query<T>;
  order(column: string, options?: { ascending?: boolean }): Query<T>;
  /** Default 100, at most 1000. */
  limit(count: number): Query<T>;
  /** Rows `from` to `to`, both included, counting from 0. */
  range(from: number, to: number): Query<T>;
  /** Exactly one row, or an error (`not_one_row`). */
  single(): Query<Row>;
  /** One row or `null`; more than one is an error. */
  maybeSingle(): Query<Row | null>;
}

export interface Client {
  auth: Auth;
  from(table: string): Query;
}

/**
 * Connect to a Haystash DB server. Rejects with a HaystashError if the list of locked columns
 * breaks a rule (`manifest_bad_signature`, `manifest_gate_key_changed`, `manifest_wrong_project`,
 * `manifest_rollback`, `manifest_downgrade`, `manifest_pin_missing`, `manifest_malformed`).
 * A client that refuses a list later returns that same error for every call until reloaded.
 */
export function createClient(url: string, options?: ClientOptions): Promise<Client>;

/** The same query builder for backends. Locked values come back as cells; write only `null`. */
export function createServiceClient(url: string, serviceKey: string, options?: { fetch?: typeof fetch }): { from(table: string): Query };

/** Is `value` a locked cell (what a service client reads in a locked column)? */
export function isLocked(value: unknown): value is string;

/** Values in memory; nothing survives a reload. */
export function memoryStorage(): Storage;

/** Values encrypted under a non-extractable WebCrypto key, kept in IndexedDB. */
export function browserStorage(dbName?: string): Storage;

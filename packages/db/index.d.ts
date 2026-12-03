// Types for @haystash/db (docs/db/SPEC.md §8).

/** Every error has a stable `code`. `status` is the HTTP status, or 0 if found on this device. */
export interface ErrorInfo {
  code: string;
  message: string;
  status: number;
  /**
   * Present (and true) only when a write was stored before the error happened, so the app
   * must not send it again. Only these codes can carry it, and only on writes:
   * `manifest_refresh_failed` (the newer list of locked columns could not be fetched after
   * the write), `bad_response` (the server answered the stored write without rows) and
   * `bad_cell` (the server's answer to the stored write holds a value this device cannot open).
   */
  stored?: true;
}

/** What `createClient` rejects with. Every other call resolves to `{ data, error }`. */
export class HaystashError extends Error implements ErrorInfo {
  name: 'HaystashError';
  code: string;
  status: number;
  stored?: true;
}

/** What every query resolves to. Exactly one of `data` and `error` is set. */
export type Result<T> = { data: T; error: null } | { data: null; error: ErrorInfo };

/**
 * Like `Result`, except that when the server created a recovery code but this device then
 * failed (`storage_failed` saving its factors, or `cancelled` because another sign-in or
 * sign-out started meanwhile), `data` is set together with `error`. Show the recovery code to
 * the user even then: it cannot be shown again.
 */
export type ResultWithCode<T> = Result<T> | { data: T; error: ErrorInfo };

export type Row = Record<string, unknown>;

/**
 * Where this device keeps its own factors, its session (with `persistSession`) and the list of
 * locked columns it has seen. Values are strings. A storage you supply receives them as they
 * are, so protect it.
 */
export interface Storage {
  /** null only if the key was never set. A value that is there but unreadable must throw. */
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
  /**
   * Keep the session (never the user's keys) in storage and resume it on the next
   * `createClient`, with no password. Default: true in browsers, false elsewhere.
   */
  persistSession?: boolean;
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
       * other device. `done` resolves once approved (or with the error that stopped it).
       */
      requestApproval(): Promise<Result<{ code: string; done: Promise<Result<{ user: User }>> }>>;
      /** Enroll this device with the recovery code. */
      recover(recoveryCode: string): Promise<Result<{ user: User }>>;
    };

/** Every method resolves to `{ data, error }`; only a missing argument throws. */
export interface Auth {
  /** Creates the account and its keys on this device. Show `recoveryCode` to the user once. */
  signUp(credentials: { email: string; password: string; name?: string }): Promise<ResultWithCode<{ user: User; recoveryCode: string }>>;
  /** `data` comes with an error only for an imported user's first sign-in (see ResultWithCode). */
  signIn(credentials: { email: string; password: string }): Promise<ResultWithCode<SignInResult>>;
  /**
   * With `persistSession`: sign in again with the stored session, no password. `createClient`
   * already does this; call it to retry (`network`, `resume_failed`). Only a refusal by the
   * server (`session_refused`) deletes the stored session; if it was the session this client
   * is signed in with, the client is signed out too (`onChange(null)`). `data` is null when no
   * session is stored.
   *
   * Every auth call that signs in (this one, signIn, signUp, recover, an approval) gives way
   * to one started after it: it then installs nothing and returns `cancelled`.
   */
  resume(): Promise<Result<{ user: User } | null>>;
  /** Forgets the keys on this device, the stored session, and ends the session at the server.
   * The device stays enrolled. */
  signOut(): Promise<Result<null>>;
  /** The signed-in user, or null. */
  readonly user: User | null;
  /** Called with the user (or null) on every sign-in and sign-out. Returns an unsubscribe. */
  onChange(fn: (user: User | null) => void): () => void;
  /** Devices waiting for approval. Their codes are not listed: the user types them. */
  pendingDevices(): Promise<Result<PendingDevice[]>>;
  approveDevice(id: string, code: string): Promise<Result<null>>;
  /** Needs the password. The old code stops working; show the new one to the user once. */
  newRecoveryCode(password: string): Promise<Result<{ recoveryCode: string }>>;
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
  /** Values may not contain `,` `(` `)` or `"`. */
  in(column: string, values: readonly unknown[]): Query<T>;
  is(column: string, value: null): Query<T>;
  /** The only `not` form: `not(column, 'is', null)`. */
  not(column: string, op: 'is', value: null): Query<T>;
  order(column: string, options?: { ascending?: boolean }): Query<T>;
  /** A whole number; default 100, at most 1000. */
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
 * Connect to a Haystash DB server. Rejects with `storage_unreadable` if this device's stored
 * state is there but cannot be read, with `bad_pin` for a `pinned` entry that is not
 * `"table.column"`, and if the list of locked columns breaks a rule (`manifest_bad_signature`, `manifest_gate_key_changed`, `manifest_wrong_project`,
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

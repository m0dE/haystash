// Types for @haystash/db (docs/db/SPEC.md §8).

/**
 * The codes an error can carry. Branch on the code, never on `message`: messages are for
 * developers and logs, not for showing to users. A code the server sends that is not listed
 * here is passed on as it is, hence `string`. The README explains what an app should do for
 * each.
 */
export type ErrorCode =
  // Accounts and devices
  /** Wrong email or password (an unknown email looks the same). 401. */
  | 'invalid_credentials'
  /** `signUp`: an account with this email already exists; sign in instead. 409. */
  | 'email_taken'
  /** Too many failed attempts for this email, or too many requests: wait, then retry. 429. */
  | 'too_many_attempts'
  /** The session ended on the server (signed out by an admin, suspended, device revoked, expired). The client has already signed out. 401. */
  | 'unauthorized'
  /** This device's sign-up was never finished: sign up again with the same email and password. 403. */
  | 'device_incomplete'
  /** The Key Gate refused this device as revoked. `signIn` answers `new_device` instead, so apps rarely see it. 403. */
  | 'device_revoked'
  /** The Key Gate refused (for example: the account is suspended or deleted; invite-only sign-up). 403. */
  | 'forbidden'
  /** The Key Gate refused the request as malformed (for example: a password under 10 characters). 400. */
  | 'bad_request'
  /** A Key Gate conflict other than `email_taken`. 409. */
  | 'conflict'
  /** No such thing on the server (a waiting device that is gone, a table that does not exist). 404. */
  | 'not_found'
  /** Any other Key Gate failure. */
  | 'gate_error'
  /** The server could not be reached, or did not answer within `timeoutMs`. */
  | 'network'
  /** `signOut` was called while this auth call was waiting or on its way; nobody was signed in. */
  | 'cancelled'
  /** A sign-up's last step was never confirmed: show `data.recoveryCode`, then `signIn`. */
  | 'unconfirmed'
  /** This device could not write its storage (full or blocked). */
  | 'storage_failed'
  /** This device's stored state is there but cannot be read (`createClient` rejects). */
  | 'storage_unreadable'
  /** `resume`: the server refused the stored session, which was deleted. Sign in. */
  | 'session_refused'
  /** `resume`: could not finish for another reason; retry. */
  | 'resume_failed'
  /** A locked value needs the user's keys, or an account call needs a signed-in user: sign in. */
  | 'not_signed_in'
  /** `recover` or `requestApproval` without a `signIn` that answered `new_device` first. */
  | 'not_signing_in'
  /** The recovery code was not accepted. */
  | 'recovery_failed'
  /** An approval failed: the typed code does not match the new device's, the request is gone, or the server answered with a request that is not this device's. */
  | 'approval_failed'
  /** The new device received keys that do not open with the code it shows (mistyped second half, or forged): the request is given up; request approval again. */
  | 'approval_abandoned'
  /** Sign-up failed on this device (not at the server). */
  | 'sign_up_failed'
  /** Unlocking this device's keys failed on this device. */
  | 'unlock_failed'
  // Passkeys and the Keeper
  /** No WebAuthn here (plain Node, an old browser), or the passkey cannot give a PRF output: nothing was recorded. Show the recovery code instead. */
  | 'passkey_unsupported'
  /** The person dismissed the passkey prompt, or it timed out. */
  | 'passkey_cancelled'
  /** This passkey is already recorded for this account. 409. */
  | 'passkey_exists'
  /** The passkey answered, but what it gave does not open this account's keys. */
  | 'passkey_failed'
  /** `usePasskey`: the account has no passkey (or none with the id the browser answered with); `removePasskey`: no such passkey. */
  | 'no_passkey'
  /** An account holds at most 10 passkeys. 400. */
  | 'too_many_passkeys'
  /** The Keeper is turned off on this server (`HAYSTASH_KEEPER`). 403. */
  | 'keeper_off'
  /** The account has no Keeper wrap. 404. */
  | 'keeper_not_set'
  /** The Keeper did not accept the id token (expired, for another app, or not made with the nonce of the last `keeperNonce()`). */
  | 'keeper_refused'
  /** The Keeper could not be reached or answered wrongly; its secret does not open this account's keys (another Google or Apple account); or `keeperNonce()` was not called first. */
  | 'keeper_failed'
  /** `createClient` was not given `keeper: { url }`. */
  | 'keeper_unconfigured'
  // Queries
  /** A filter or ordering on a locked column, in any state (status 0: refused before any request), or a server refusal of a locked value. */
  | 'locked_column'
  /** The server names a locked column as the table's primary key: its rows are refused and nothing is settled. Tell the operator. */
  | 'locked_primary_key'
  /** A locked value read back could not be opened (not a cell, wrong key, damaged): nothing was returned. */
  | 'bad_cell'
  /** A value does not fit its column (a locked column's type, or the server's). */
  | 'invalid_value'
  /** Rows must be objects; a key differs from a locked column only in letter case. */
  | 'invalid_rows'
  /** A row with locked values must belong to the signed-in user. */
  | 'owner_mismatch'
  /** The signed-in account is suspended or not yet active. 403. */
  | 'account_not_active'
  /** A builder mistake: one of insert, update or delete; limit or range; `includeStored` on a write. */
  | 'bad_query'
  /** `in` values with `,` `(` `)` or `"`; `is`/`not` other than null. */
  | 'bad_filter'
  /** Not a table name. */
  | 'bad_table'
  /** `update` or `delete` without a filter. */
  | 'filter_required'
  /** `single`/`maybeSingle` got another number of rows. */
  | 'not_one_row'
  /** The server's answer had no rows. */
  | 'bad_response'
  /** A write was refused because the list of locked columns changed; already retried once. 409. */
  | 'manifest_stale'
  // The list of locked columns (each stops the client until it is reloaded, except the first)
  /** The newer list of locked columns (the server's, or one another tab of this device has seen) could not be fetched; nothing was read or sent (see `stored` for writes). */
  | 'manifest_refresh_failed'
  | 'manifest_bad_signature'
  | 'manifest_gate_key_changed'
  | 'manifest_wrong_project'
  | 'manifest_rollback'
  | 'manifest_downgrade'
  /** A `pinned` column is not locked on this server (also: the table is not set up yet). */
  | 'manifest_pin_missing'
  | 'manifest_malformed'
  /** A column the device has seen is moved back to an earlier state, or into one it does not know. */
  | 'manifest_state_backwards'
  /** The server signed two different lists at one version. The client has stopped until reloaded. */
  | 'manifest_equivocation'
  /** A sign-in the server answered as a first sign-up, on a device that holds this email's factors: refused, nothing changed. */
  | 'claim_refused'
  /** A sign-up the server answered with an account this device already holds factors for: refused, nothing stored. Also `signInWithTicket` when the server says the account has no keys yet, on a device that holds factors for that user. */
  | 'sign_up_refused'
  /** `signInWithTicket` or `newRecoveryCode({ ticket })`: the server named another user than `userId` (or the signed-in user). Nobody was signed in, nothing stored. */
  | 'wrong_user'
  // service.auth.createTicket
  /** `id` is not `[A-Za-z0-9_-]{1,64}`. 400. */
  | 'invalid_id'
  /** The user is suspended: no ticket. 403. */
  | 'user_suspended'
  /** The user was deleted (ids are not reused): no ticket. 409. */
  | 'user_deleted'
  /** A `pinned` entry is not `"table.column"`. */
  | 'bad_pin'
  // Offline tables (db.local, db.sync)
  /** `db.local(table)`: the table is not in `offline.tables`, or the server says it is not offline. */
  | 'not_offline'
  /** `signOut()` while local writes are pending: sync first, or pass `{ discardPending: true }`. */
  | 'pending_writes'
  /** A locked value written with the keys closed, on a device never unlocked since it was set up. */
  | 'keys_closed'
  /** No local copy is open on this device (Rust side). */
  | 'local_closed'
  /** An offline update or delete whose row the server no longer has (404). Dropped and removed locally. */
  | 'row_gone'
  /** A write dropped because the insert of its row was refused. */
  | 'depends_on_refused'
  /** The server will not continue from this device's cursor: a full sync follows (410). */
  | 'resync_required'
  /** A pending value for a column dropped on the server was taken out; the write still went. */
  | 'column_dropped'
  /** A write first sent more than 29 days ago whose outcome is unknown: dropped, not sent again. */
  | 'op_expired'
  /** The device storage key was missing: the local copy, with its pending writes, was deleted. */
  | 'storage_key_lost'
  /** Something failed on this device that has no code of its own. */
  | 'unexpected'
  /** `http_<status>`, or a code from the server not listed here. */
  | (string & {});

/** Every error has a stable `code`. `status` is the HTTP status, or 0 if found on this device. */
export interface ErrorInfo {
  code: ErrorCode;
  /** For developers and logs. Not written for end users: show your own text for each code. */
  message: string;
  status: number;
  /**
   * Present (and true) on an error returned for a write that the server had already stored
   * when the error happened (whatever its code), so the app must not send it again. Absent on
   * reads, on writes that were not stored, and on writes whose outcome is unknown: after a
   * `network` error on a write (a timeout included) the app cannot know whether it was
   * stored. Insert with a primary key the app chooses (a UUID, say) so that sending the same
   * row again is safe.
   */
  stored?: true;
}

/** What `createClient` rejects with. Every other call resolves to `{ data, error }`. */
export class HaystashError extends Error implements ErrorInfo {
  name: 'HaystashError';
  code: ErrorCode;
  status: number;
  stored?: true;
}

/** What every query resolves to. Exactly one of `data` and `error` is set. */
export type Result<T> = { data: T; error: null } | { data: null; error: ErrorInfo };

/**
 * A select with `includeStored()`: `stored` is what `data` was made from, the rows exactly as
 * the server sent them (locked values as cells), in the same order (one row or `null` with
 * `single`/`maybeSingle`). Absent on an error.
 */
export type ResultWithStored<T> = { data: T; error: null; stored: T } | { data: null; error: ErrorInfo; stored?: undefined };

/**
 * Like `Result`, except that when the server created a recovery code but this device then
 * failed (`storage_failed` saving its factors, or `cancelled` because `signOut` was called
 * meanwhile), `data` is set together with `error`. Show the recovery code to
 * the user even then: it cannot be shown again.
 */
export type ResultWithCode<T> = Result<T> | { data: T; error: ErrorInfo };

/**
 * A sign-up (or an imported user's first sign-in) whose last step the server never confirmed,
 * even after retrying: `error.code` is `'unconfirmed'`. Nobody is signed in, and this device
 * kept its factors. Show `data.recoveryCode` (it cannot be shown again), then call `signIn`
 * with the same email and password: it signs in if the account was finished. If that sign-in
 * is refused, the account was not finished: call `signUp` again with the same password.
 */
export type Unconfirmed = { data: { recoveryCode: string }; error: ErrorInfo };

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
   * Each request to the server gives up after this long, as a `network` error. A whole number
   * of milliseconds from 1 to 600000 (ten minutes); anything else throws. Default 30000.
   */
  timeoutMs?: number;
  /**
   * Keep the session (never the user's keys) in storage and resume it on the next
   * `createClient`, with no password. Default: true in browsers, false elsewhere.
   */
  persistSession?: boolean;
  /**
   * The name other devices see when this one asks for approval. Default: the browser and
   * system ("Chrome on Linux", "Safari on iPhone"; "Web browser" if not known), or "Node.js".
   */
  deviceName?: string;
  /**
   * The WebAuthn relying party for passkeys. `rpId` defaults to the page's host (a passkey
   * works only on that host and its subdomains); `rpName` to `rpId` or the host.
   */
  passkeys?: { rpId?: string; rpName?: string };
  /** Replaces `navigator.credentials` (for tests). Outside a browser, without it, every passkey call is `passkey_unsupported`. */
  credentials?: { create(options: object): Promise<unknown>; get(options: object): Promise<unknown> };
  /**
   * The Keeper (only for apps that sign people in with Google or Apple and accept its weaker
   * promise): its address, from the app's code. https, or http for localhost and 127.0.0.1;
   * anything else throws. Without it every Keeper call is `keeper_unconfigured`.
   */
  keeper?: { url: string };
  /**
   * Offline tables (opt-in): keep this user's rows of these tables on the device, readable and
   * writable with no network, synced when it is back. Each must be an `owner` table made
   * offline on the server. Adds `db.local(table)`, `db.sync` and `db.close()`.
   */
  offline?: OfflineOptions;
}

export interface OfflineOptions {
  tables: string[];
  /** Where the local copy is kept: IndexedDB in browsers, memory in Node (the default). */
  store?: LocalStoreAdapter;
  /** How often to pull when nothing pings, in ms (default 45000, with jitter). */
  pollMs?: number;
  /** Listen for change pings (default true). */
  stream?: boolean;
}

/** Records of the local copy, each sealed on the device (opaque bytes). See `memoryLocalStore`. */
export interface LocalStoreAdapter {
  open(ns: string): {
    get(store: string, key: string): Promise<Uint8Array | null>;
    list(store: string): Promise<[string, Uint8Array][]>;
    /** All or nothing. */
    write(ops: ({ store: string; key: string; value: Uint8Array } | { store: string; key: string; delete: true } | { store: string; clear: true })[]): Promise<void>;
    wipe(): Promise<void>;
  };
}

/** What a locked value reads as while the keys are closed (an offline start, signed out). */
export interface LockedValue { locked: true }

export type LocalCondition =
  | unknown
  | { eq?: unknown; neq?: unknown; gt?: unknown; gte?: unknown; lt?: unknown; lte?: unknown; in?: unknown[] };

export interface LocalQuery {
  /** `{ column: value }` (equal) or `{ column: { gt, gte, lt, lte, eq, neq, in } }`, or a function of the row. */
  where?: Record<string, LocalCondition> | ((row: Row) => boolean);
  /** Case-insensitive text search: `'text'` in any column except the key and `owner`, or `{ column: 'text' }`. Locked columns too, once the keys are open. */
  search?: string | Record<string, string>;
  /** `'column'`, `['column', 'asc' | 'desc']` or a list of those. Strings compare by code unit (not Postgres collation). */
  order?: string | [string, ('asc' | 'desc')?] | (string | [string, ('asc' | 'desc')?])[];
  limit?: number;
  offset?: number;
}

/**
 * The local copy of one offline table. Writes apply at once (no network) and go into the
 * outbox; locked values become cells when the write is made. Local errors throw a
 * `HaystashError` (`not_signed_in`, `not_found`, `conflict`, `immutable_column`,
 * `invalid_value`, `keys_closed`, `manifest_*`).
 */
export interface LocalTable {
  /** One row or several; the primary key (a uuid) is made here unless given. Resolves to the row(s) as they now read. */
  insert<R extends Row | Row[]>(rows: R): Promise<R extends Row[] ? Row[] : Row>;
  update(id: string, values: Row): Promise<Row>;
  delete(id: string): Promise<null>;
  select(query?: LocalQuery): Promise<Row[]>;
  /** `fn(rows)` now and after every change; returns a function that stops it. */
  subscribe(fn: (rows: Row[]) => void, query?: LocalQuery): () => void;
}

export interface SyncStatus {
  online: boolean;
  syncing: boolean;
  /** Writes not yet accepted by the server. */
  pending: number;
  /** ms since epoch of the last complete round, or null. */
  lastSynced: number | null;
  /** Locked values can be read and written as Device cells (signed in as the copy's user). */
  keysOpen: boolean;
  /** Why syncing stopped until the user signs in again: `'session_expired'`, `'account_not_active'`, or null. */
  stopped: string | null;
  /** Whose local copy is open, or null. */
  user: string | null;
}

/** A write the server refused (or whose row is gone, or that expired): it was dropped from the
 * outbox. With `op: null`, something found on this device or in a pulled row (`bad_cell` names
 * the row with `table` and `pk`). Errors from before the first listener are told to it. */
export interface SyncError {
  op: { id: string; table: string; kind: 'insert' | 'update' | 'delete'; pk: string } | null;
  table?: string;
  pk?: string;
  code: ErrorCode;
  message: string;
  status: number;
}

export interface Sync {
  readonly status: SyncStatus;
  on(event: 'status', fn: (status: SyncStatus) => void): () => void;
  on(event: 'change', fn: (e: { table: string }) => void): () => void;
  on(event: 'error', fn: (e: SyncError) => void): () => void;
  /** Push the outbox and pull every table now. */
  now(): Promise<Result<SyncStatus>>;
}

export interface Passkey {
  /** The WebAuthn credential id (base64url). */
  id: string;
  name: string;
  created: number;
  /** When it last opened the keys on a new device, or null. */
  lastUsed: number | null;
}

export interface User {
  id: string;
  /** null for an account that signs in with tickets (`signInWithTicket`): the app knows its users' emails. */
  email: string | null;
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
      /** Never set here; listed so that `data?.recoveryCode` can be read on any result. */
      recoveryCode?: never;
      /**
       * Ask a signed-in device to approve this one. Show `code` here (six groups of four,
       * made on this device; the last two groups never leave it); the user types it on the
       * other device. `done` resolves once approved, or with the error that stopped it
       * (`cancelled` if this device signed out, or a user was signed in here meanwhile;
       * `approval_abandoned` if keys arrived that do not open with this code).
       */
      requestApproval(): Promise<Result<{ code: string; done: Promise<Result<{ user: User }>> }>>;
      /** Enroll this device with the recovery code. */
      recover(recoveryCode: string): Promise<Result<{ user: User }>>;
      /** The account has a passkey: offer `usePasskey()` before the recovery code. */
      hasPasskey: boolean;
      /**
       * Enroll this device with one of the account's passkeys (one fingerprint or face
       * prompt; call it from a click). Errors: `no_passkey`, `passkey_cancelled`,
       * `passkey_failed`, `passkey_unsupported`.
       */
      usePasskey(): Promise<Result<{ user: User }>>;
      /** The account has a Keeper wrap. */
      hasKeeper: boolean;
      /**
       * Enroll this device with the Keeper: `idToken` from a Google or Apple sign-in made with
       * the nonce of `keeperNonce()`. Errors: `keeper_off`, `keeper_not_set`, `keeper_refused`,
       * `keeper_failed`, `keeper_unconfigured`.
       */
      useKeeper(args: { idToken: string }): Promise<Result<{ user: User }>>;
    };

/**
 * Every method resolves to `{ data, error }`; only a missing or malformed argument throws
 * (rejects with a TypeError): an email that starts with `id:` (reserved), a `userId` that is not
 * 1-64 of `A-Z a-z 0-9 _ -`.
 *
 * When the session ends on the server (signed out by an admin, suspended, this device revoked,
 * expired), the call that finds out returns `unauthorized` and the client signs itself out:
 * `user` becomes null, the stored session is deleted and `onChange(null)` fires once.
 *
 * Order of auth calls: `signUp`, `signIn`, `signInWithTicket`, `recover`, `usePasskey`,
 * `useKeeper`, `requestApproval`, `resume`, `newRecoveryCode` and the passkey and Keeper calls
 * run one at a time, in the order called. `signOut` takes effect at once: it
 * clears the user and the stored session, and every auth call made before it ends with error
 * `cancelled` and signs nobody in. `signIn`, `signInWithTicket` and `signUp` first sign out
 * whoever is signed in.
 */
export interface Auth {
  /** Creates the account and its keys on this device. Show `recoveryCode` to the user once,
   * even when `error` is set (see ResultWithCode and Unconfirmed). */
  signUp(credentials: { email: string; password: string; name?: string }): Promise<ResultWithCode<{ user: User; recoveryCode: string }> | Unconfirmed>;
  /** Show `data.recoveryCode` when present (an imported user's first sign-in), even when
   * `error` is set (see ResultWithCode and Unconfirmed). On a device that was revoked (or
   * when the server names another user), the right password answers `new_device`; the old
   * factors are kept until recovery or approval completes, and only then replaced. */
  signIn(credentials: { email: string; password: string }): Promise<ResultWithCode<SignInResult> | Unconfirmed>;
  /**
   * For an app with its own sign-in, in place of `signUp` and `signIn`: `ticket` is a one-time
   * ticket the app's backend got for `userId` (`service.auth.createTicket`; 1-64 of
   * `A-Z a-z 0-9 _ -`). Factors this device holds for that user under an email (an account
   * that also has a password) are used too. Resolves as
   * `signIn` does; `recoveryCode` is present when this device became the account's first (show
   * it once, even when `error` is set). `user.email` is null. `wrong_user` if the server names
   * anyone else. A ticket works once: after `device_revoked`, get a new ticket and call again
   * (that call answers `new_device`). A stored session resumes as usual, so a ticket is needed
   * only when there is none.
   */
  signInWithTicket(args: { userId: string; ticket: string }): Promise<ResultWithCode<SignInResult> | Unconfirmed>;
  /**
   * With `persistSession`: sign in again with the stored session, no password. `createClient`
   * already does this; call it to retry (`network`, `resume_failed`). While a user is signed
   * in it does nothing and returns that user. Only a refusal by the server (`session_refused`)
   * deletes the stored session, and only if it is still the one refused. `data` is null when
   * no session is stored.
   */
  resume(): Promise<Result<{ user: User } | null>>;
  /** At once: forgets the keys on this device and the stored session, and cancels auth calls
   * made before it. Then ends the session at the server. The device stays enrolled. */
  signOut(): Promise<Result<null>>;
  /** The signed-in user, or null. */
  readonly user: User | null;
  /** Called with the user (or null) once each time `user` changes. Returns an unsubscribe. */
  onChange(fn: (user: User | null) => void): () => void;
  /** Devices waiting for approval. Their codes are not listed: the user types them. */
  pendingDevices(): Promise<Result<PendingDevice[]>>;
  approveDevice(id: string, code: string): Promise<Result<null>>;
  /** Needs the password, or `{ ticket }` (a fresh ticket for this user) for an account that
   * signs in with tickets. The old code stops working; show the new one to the user once. Once
   * the server has issued it, it is returned even if `signOut` was called meanwhile (the one
   * auth call that is not then `cancelled`). */
  newRecoveryCode(password: string | { ticket: string }): Promise<Result<{ recoveryCode: string }>>;
  passkeys: {
    /** WebAuthn is there and the browser does not say the PRF extension is missing. */
    supported(): Promise<boolean>;
  };
  /**
   * Signed in; call it from a click. Creates a passkey for this account and records it as a way
   * into the keys on a new device, in place of the recovery code. Success means the server
   * accepted the wrap (a server that drops it leaves the person without this way back, so keep
   * offering a second way). Errors:
   * `passkey_unsupported` (nothing recorded), `passkey_cancelled`, `passkey_exists`,
   * `not_signed_in`.
   */
  addPasskey(args: { name: string }): Promise<Result<{ id: string }>>;
  /** Signed in: the account's passkeys, oldest first. */
  listPasskeys(): Promise<Result<Passkey[]>>;
  /** Signed in: stop recording a passkey (`no_passkey` if it is not). */
  removePasskey(id: string): Promise<Result<null>>;
  /**
   * Makes a one-time key on this device (replacing any before) and resolves to the nonce to
   * pass to the Google or Apple sign-in, so a merely copied id token opens nothing without this
   * device's key (a backend that runs the sign-in itself is not stopped by this). The key is
   * kept for the next `setKeeper` or `useKeeper`, until replaced or `signOut`. Rejects with
   * `keeper_unconfigured` without the `keeper` option.
   */
  keeperNonce(): Promise<string>;
  /** Signed in: store (or replace) the Keeper wrap, with an id token made with `keeperNonce()`. */
  setKeeper(args: { idToken: string }): Promise<Result<null>>;
  /** Signed in: remove the Keeper wrap (`keeper_not_set` if there is none). */
  removeKeeper(): Promise<Result<null>>;
}

/**
 * A query on one table: chain, then `await` for `{ data, error }`. Filters and ordering on a
 * locked column fail with `locked_column` before any request.
 */
export interface Query<T = Row[], WithStored extends boolean = false>
  extends PromiseLike<WithStored extends true ? ResultWithStored<T> : Result<T>> {
  /**
   * `'*'` (default), `'id,title'` or `['id', 'title']`. Reads only; writes return whole rows.
   * A read of a locked column that leaves out the primary key asks the server for the key too
   * (to settle migrated cells) and leaves it out of `data` and `stored`.
   */
  select(columns?: string | string[]): Query<T, WithStored>;
  /** One row or an array (up to 1000). Resolves to the inserted rows. */
  insert(rows: Row | Row[]): Query<Row[]>;
  /** Needs a filter. Resolves to the changed rows. */
  update(values: Row): Query<Row[]>;
  /** Needs a filter. Resolves to the deleted rows. */
  delete(): Query<Row[]>;
  eq(column: string, value: unknown): Query<T, WithStored>;
  neq(column: string, value: unknown): Query<T, WithStored>;
  gt(column: string, value: unknown): Query<T, WithStored>;
  gte(column: string, value: unknown): Query<T, WithStored>;
  lt(column: string, value: unknown): Query<T, WithStored>;
  lte(column: string, value: unknown): Query<T, WithStored>;
  like(column: string, pattern: string): Query<T, WithStored>;
  ilike(column: string, pattern: string): Query<T, WithStored>;
  /** Values may not contain `,` `(` `)` or `"`. */
  in(column: string, values: readonly unknown[]): Query<T, WithStored>;
  is(column: string, value: null): Query<T, WithStored>;
  /** The only `not` form: `not(column, 'is', null)`. */
  not(column: string, op: 'is', value: null): Query<T, WithStored>;
  order(column: string, options?: { ascending?: boolean }): Query<T, WithStored>;
  /** A whole number; default 100, at most 1000. */
  limit(count: number): Query<T, WithStored>;
  /** Rows `from` to `to`, both included, counting from 0. */
  range(from: number, to: number): Query<T, WithStored>;
  /** Exactly one row, or an error (`not_one_row`). */
  single(): Query<Row, WithStored>;
  /** One row or `null`; more than one is an error. */
  maybeSingle(): Query<Row | null, WithStored>;
  /**
   * Also return `stored`: the same rows exactly as the server sent them, locked values as the
   * cells it holds, from the same response (no extra request; `data` is opened and settled as
   * usual). For showing what the server, or anyone who copies the database, can see. With the
   * service client `stored` equals `data`. Selects only (`bad_query` on a write).
   */
  includeStored(): Query<T, true>;
}

export interface Client {
  auth: Auth;
  from(table: string): Query;
}

/** A client made with the `offline` option. */
export interface OfflineClient extends Client {
  auth: Auth & {
    /** Also deletes this user's local copy and outbox; refused (`pending_writes`) while writes are pending unless `discardPending`. */
    signOut(options?: { discardPending?: boolean }): Promise<Result<null>>;
  };
  /** The local copy of an offline table; throws `not_offline` otherwise. */
  local(table: string): LocalTable;
  sync: Sync;
  /** Stop syncing and close the local copy (kept on the device). */
  close(): Promise<void>;
}

/**
 * Connect to a Haystash DB server. Rejects with `storage_unreadable` if this device's stored
 * state is there but cannot be read, with `bad_pin` for a `pinned` entry that is not
 * `"table.column"`, and if the list of locked columns breaks a rule (`manifest_bad_signature`, `manifest_gate_key_changed`, `manifest_wrong_project`,
 * `manifest_rollback`, `manifest_downgrade`, `manifest_pin_missing`, `manifest_malformed`,
 * `manifest_state_backwards`, `manifest_equivocation`).
 * A client that refuses a list later returns that same error for every call until reloaded.
 */
export function createClient(url: string, options: ClientOptions & { offline: OfflineOptions }): Promise<OfflineClient>;
export function createClient(url: string, options?: ClientOptions): Promise<Client>;

/** What the service key does for an app's own sign-in (SPEC §7 item 17). */
export interface ServiceAuth {
  /**
   * A one-time sign-in ticket for a user your backend has signed in itself, to hand to that
   * user's browser for `db.auth.signInWithTicket`. `id` is your app's user id
   * (`[A-Za-z0-9_-]{1,64}`); `email` and `name` are for display only. It works once, for
   * `expiresIn` seconds. Never log it.
   */
  createTicket(user: { id: string; email?: string; name?: string }): Promise<Result<{ ticket: string; expiresIn: number }>>;
}

/** The same query builder for backends. Locked values come back as cells; write only `null`. */
export function createServiceClient(url: string, serviceKey: string, options?: { fetch?: typeof fetch; timeoutMs?: number }): { from(table: string): Query; auth: ServiceAuth };

/** Is `value` a locked cell (what a service client reads in a locked column)? */
export function isLocked(value: unknown): value is string;

/** Values in memory; nothing survives a reload. */
export function memoryStorage(): Storage;

/** Values encrypted under a non-extractable WebCrypto key, kept in IndexedDB. */
export function browserStorage(dbName?: string): Storage;

/**
 * Node: values in one JSON file at `path` (mode 0600, replaced atomically), so a script keeps
 * its device between runs. Not encrypted: protect the file. A file that cannot be read as
 * stored values is `storage_unreadable`.
 */
export function fileStorage(path: string): Storage;

/** Offline tables: the local copy in memory (the default in Node). Give one adapter to two clients to share it. */
export function memoryLocalStore(): LocalStoreAdapter & { records(): [string, string, string, Uint8Array][] };

/** Offline tables: the local copy in IndexedDB (the default in browsers). */
export function indexedDbLocalStore(dbName?: string): LocalStoreAdapter;

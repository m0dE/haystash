// The app's screens. Which one shows is one piece of state, `screen`:
//   loading → signed out (sign in / create account) → a way back in (passkey or recovery code)
//   → notes; or, on a browser this account has not used, "new device" (passkey or code).
import { useEffect, useState } from 'react';
import { connect } from './haystash.js';
import { Notes } from './Notes.jsx';
import { Shell } from './Shell.jsx';

// The flag only records that this person said they saved a recovery code on this browser.
const savedFlag = id => `notes.code-saved.${id}`;
const markSaved = id => localStorage.setItem(savedFlag(id), '1');

export default function App() {
  const [db, setDb] = useState(null);
  const [screen, setScreen] = useState({ kind: 'loading' });

  useEffect(() => {
    let off = () => {};
    connect().then(
      client => {
        setDb(client);
        // The server can end a session (signed out by an admin, device removed, expired):
        // the client signs itself out and says so here.
        off = client.auth.onChange(user => { if (!user) setScreen({ kind: 'signedOut' }); });
        if (client.auth.user) openNotes(client);
        else setScreen({ kind: 'signedOut' });
      },
      e => setScreen(e?.code === 'manifest_pin_missing' ? { kind: 'notSetUp' } : { kind: 'error', error: e }),
    );
    return () => off();
  }, []);

  /** Notes, once the person has a way back in: a passkey, or a recovery code they saved here. */
  async function openNotes(client = db) {
    const user = client.auth.user;
    if (!localStorage.getItem(savedFlag(user.id))) {
      const r = await client.auth.listPasskeys();
      if (!r.error && r.data.length === 0) return setScreen({ kind: 'protect', code: null });
    }
    setScreen({ kind: 'notes' });
  }

  const done = () => { markSaved(db.auth.user.id); setScreen({ kind: 'notes' }); };

  switch (screen.kind) {
    case 'loading':
      return <Shell><p className="muted">Connecting…</p></Shell>;
    case 'notSetUp':
      return (
        <Shell title="Not set up yet">
          <p>The server does not list <code>notes.body</code> as a locked column, so this app will not run.</p>
          <p>Run <code>npm run setup</code>, then reload.</p>
        </Shell>
      );
    case 'error':
      return (
        <Shell title="Cannot connect">
          <p>{screen.error?.message ?? String(screen.error)}</p>
          <p className="muted">Is Haystash running at the address in <code>.env</code>?</p>
        </Shell>
      );
    case 'signedOut':
      return <SignIn db={db} notice={screen.notice} onDone={result => {
        if (result.newDevice) return setScreen({ kind: 'newDevice', nd: result.newDevice });
        if (result.code && db.auth.user) return setScreen({ kind: 'protect', code: result.code });
        if (result.code) return setScreen({ kind: 'code', code: result.code, signedIn: false });
        openNotes();
      }} />;
    case 'protect':
      return <Protect db={db} code={screen.code} onDone={done}
        onShowCode={code => setScreen({ kind: 'code', code, signedIn: true })} />;
    case 'code':
      return <SaveCode code={screen.code} signedIn={screen.signedIn}
        onDone={() => (screen.signedIn ? done() : setScreen({ kind: 'signedOut', notice: 'Sign in to finish setting up this browser.' }))} />;
    case 'newDevice':
      return <NewDevice nd={screen.nd} onDone={done} />;
    case 'notes':
      return <Notes db={db} onSignOut={() => db.auth.signOut()} />;
  }
}

/** Run `fn` with the button busy; return its result. */
function useBusy() {
  const [busy, setBusy] = useState(false);
  const run = async fn => {
    setBusy(true);
    try { return await fn(); } finally { setBusy(false); }
  };
  return [busy, run];
}

const messages = {
  invalid_credentials: 'That email and password do not match an account.',
  email_taken: 'An account with this email exists. Sign in instead.',
  bad_request: 'Check the email, and use a password of at least 10 characters.',
  too_many_attempts: 'Too many attempts. Wait a minute and try again.',
  rate_limited: 'Too many attempts. Wait a minute and try again.',
  network: 'Haystash could not be reached. Check your connection.',
  passkey_cancelled: 'The passkey prompt was closed. Try again, or use the recovery code.',
  passkey_failed: 'That passkey does not open this account.',
  no_passkey: 'This account has no passkey. Use the recovery code.',
  passkey_unsupported: 'This browser cannot use a passkey here. Use the recovery code.',
  recovery_failed: 'That recovery code was not accepted.',
};
const message = e => messages[e.code] ?? `Something went wrong (${e.code}).`;

// ---- Sign in, or create an account ---------------------------------------------------------
function SignIn({ db, notice, onDone }) {
  const [mode, setMode] = useState('signin');
  const [error, setError] = useState('');
  const [busy, run] = useBusy();

  async function submit(e) {
    e.preventDefault();
    setError('');
    const form = new FormData(e.currentTarget);
    const creds = { email: form.get('email').trim(), password: form.get('password') };
    const r = await run(() => (mode === 'signup' ? db.auth.signUp(creds) : db.auth.signIn(creds)));
    // A recovery code is made once (sign-up, or an imported user's first sign-in). Show it even
    // when there is also an error: the account exists and the code cannot be shown again.
    if (r.data?.recoveryCode) return onDone({ code: r.data.recoveryCode });
    if (r.error) return setError(message(r.error));
    if (r.data.status === 'new_device') return onDone({ newDevice: r.data });
    onDone({});
  }

  const signup = mode === 'signup';
  return (
    <Shell title={signup ? 'Create an account' : 'Sign in'}>
      {notice && <p className="notice">{notice}</p>}
      <form onSubmit={submit} className="stack">
        <label>Email<input name="email" type="email" autoComplete="email" required /></label>
        <label>Password
          <input name="password" type="password" minLength={10} required autoComplete={signup ? 'new-password' : 'current-password'} />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <button className="primary" disabled={busy}>{busy ? (signup ? 'Making your keys…' : 'Signing in…') : signup ? 'Create account' : 'Sign in'}</button>
      </form>
      <button className="link" onClick={() => { setMode(signup ? 'signin' : 'signup'); setError(''); }}>
        {signup ? 'I have an account' : 'Create an account'}
      </button>
    </Shell>
  );
}

// ---- A way back in: a passkey, or the recovery code ----------------------------------------
// Note bodies are encrypted with keys only this person's devices hold. If they lose every
// device, a passkey (synced by their phone or password manager) or the recovery code is the
// only way back: the server cannot reset it.
function Protect({ db, code, onDone, onShowCode }) {
  const [supported, setSupported] = useState(null);
  const [error, setError] = useState('');
  const [busy, run] = useBusy();
  useEffect(() => { db.auth.passkeys.supported().then(setSupported); }, [db]);

  async function addPasskey() {
    setError('');
    const r = await run(() => db.auth.addPasskey({ name: db.auth.user.email ?? 'Notes' }));
    if (!r.error) return onDone();
    setError(message(r.error));
  }

  // No code in memory (the page was reloaded): a new one, after the password.
  async function newCode(e) {
    e.preventDefault();
    setError('');
    const r = await run(() => db.auth.newRecoveryCode(new FormData(e.currentTarget).get('password')));
    if (r.error) return setError(message(r.error));
    onShowCode(r.data.recoveryCode);
  }

  return (
    <Shell title="Keep a way back in">
      <p>Your notes are encrypted in this browser with keys nobody else holds, not even the server.
        If you lose this device, you need one of these to read them again.</p>
      {supported && (
        <button className="primary" disabled={busy} onClick={addPasskey}>Use a passkey (fingerprint, face or screen lock)</button>
      )}
      {code ? (
        <button className={supported ? 'link' : 'primary'} onClick={() => onShowCode(code)}>Use a recovery code instead</button>
      ) : (
        <form onSubmit={newCode} className="stack">
          <label>Or get a new recovery code: your password
            <input name="password" type="password" autoComplete="current-password" required />
          </label>
          <button disabled={busy}>Get a recovery code</button>
        </form>
      )}
      {error && <p className="error" role="alert">{error}</p>}
    </Shell>
  );
}

function SaveCode({ code, signedIn, onDone }) {
  const [saved, setSaved] = useState(false);
  return (
    <Shell title="Save your recovery code">
      <p>It is shown only now. With your password it opens your notes on a new device. Keep it in a password manager.</p>
      <p className="code" data-recovery-code={code}>{code}</p>
      <button onClick={() => navigator.clipboard?.writeText(code)}>Copy</button>
      <label className="check"><input type="checkbox" checked={saved} onChange={e => setSaved(e.target.checked)} /> I have saved it</label>
      <button className="primary" disabled={!saved} onClick={onDone}>{signedIn ? 'Open my notes' : 'Continue'}</button>
    </Shell>
  );
}

// ---- A browser this account has not used before --------------------------------------------
function NewDevice({ nd, onDone }) {
  const [error, setError] = useState('');
  const [busy, run] = useBusy();
  const finish = r => (r.error ? setError(message(r.error)) : onDone());

  return (
    <Shell title="New device">
      <p>This browser has no keys for your notes yet. Open them with your passkey or your recovery code.</p>
      {nd.hasPasskey && (
        <button className="primary" disabled={busy} onClick={async () => { setError(''); finish(await run(() => nd.usePasskey())); }}>
          Use your passkey
        </button>
      )}
      <form className="stack" onSubmit={async e => {
        e.preventDefault();
        setError('');
        const typed = new FormData(e.currentTarget).get('code').replace(/\s+/g, '');
        finish(await run(() => nd.recover(typed)));
      }}>
        <label>Recovery code<input name="code" autoComplete="off" spellCheck="false" required /></label>
        <button disabled={busy}>Use recovery code</button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
    </Shell>
  );
}

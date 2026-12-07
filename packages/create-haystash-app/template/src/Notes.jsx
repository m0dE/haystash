// The notes: list, add, delete. `title` is an ordinary column; `body` is locked, so the client
// encrypts it here before sending and decrypts it after reading. The toggle shows each note as
// the server stores it; the panel at the bottom shows what this app's backend can see.
import { useEffect, useState } from 'react';
import { Shell } from './Shell.jsx';

export function Notes({ db, onSignOut }) {
  const [notes, setNotes] = useState(null);
  const [stored, setStored] = useState({});
  const [showStored, setShowStored] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function load() {
    const r = await db.from('notes').select('id, title, body, created_at')
      .order('created_at', { ascending: false }).limit(100).includeStored();
    if (r.error) return setError(`Could not load notes (${r.error.code}).`);
    setNotes(r.data);
    // `stored` is the same response before the client opened it.
    setStored(Object.fromEntries(r.stored.map(row => [row.id, row.body])));
  }
  useEffect(() => { load(); }, []);

  async function add(e) {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    setError('');
    setBusy(true);
    const r = await db.from('notes').insert({ title: data.get('title').trim(), body: data.get('body') });
    setBusy(false);
    if (r.error) return setError(`Not saved (${r.error.code}).`);
    form.reset();
    load();
  }

  async function remove(id) {
    const r = await db.from('notes').delete().eq('id', id);
    if (r.error) return setError(`Not deleted (${r.error.code}).`);
    load();
  }

  return (
    <Shell wide>
      <header className="bar">
        <span className="muted">{db.auth.user?.email}</span>
        <button className="link" onClick={onSignOut}>Sign out</button>
      </header>

      <form className="stack card" onSubmit={add}>
        <label>Title <span className="muted">(ordinary: your backend can read it)</span>
          <input name="title" required maxLength={200} />
        </label>
        <label>Body <span className="muted">(locked: encrypted in this browser)</span>
          <textarea name="body" rows={4} required />
        </label>
        <button className="primary" disabled={busy}>{busy ? 'Saving…' : 'Add note'}</button>
      </form>

      <label className="check">
        <input type="checkbox" checked={showStored} onChange={e => setShowStored(e.target.checked)} />
        Show what the server stores
      </label>
      {error && <p className="error" role="alert">{error}</p>}

      {notes === null ? <p className="muted">Loading…</p> : notes.length === 0 ? <p className="muted">No notes yet.</p> : (
        <ul className="notes">
          {notes.map(n => (
            <li key={n.id} className="card note">
              <div className="note-head">
                <h2>{n.title}</h2>
                <button className="link" onClick={() => remove(n.id)} aria-label={`Delete ${n.title}`}>Delete</button>
              </div>
              <p className="body">{n.body}</p>
              {showStored && <p className="stored" title="notes.body as stored on the server">{stored[n.id]}</p>}
            </li>
          ))}
        </ul>
      )}

      <BackendStats key={notes?.length} />
    </Shell>
  );
}

/** What the app's own backend sees, from /api/stats (server/index.js). */
function BackendStats() {
  const [stats, setStats] = useState(null);
  useEffect(() => {
    fetch('/api/stats').then(r => r.json()).then(setStats, () => setStats({ code: 'unreachable' }));
  }, []);
  if (!stats) return null;
  return (
    <section className="card backend">
      <h2>Your backend sees</h2>
      {stats.code ? <p className="muted">The backend did not answer ({stats.code}). Is it running?</p> : (
        <>
          <p>{stats.notes} notes from {stats.people} {stats.people === 1 ? 'person' : 'people'}.
            Bodies: {stats.bodies.ciphertext} ciphertext, {stats.bodies.readable} readable.</p>
          {stats.bodies.sample && <p className="stored" data-backend-sample>{stats.bodies.sample}</p>}
        </>
      )}
    </section>
  );
}

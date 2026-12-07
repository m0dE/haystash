// The old app's data: Lanternfall, a small (made-up) online game with a community site.
//
// The old app never kept a password in plain text, only its bcrypt hash. The passwords are here
// only so this walkthrough can sign in as its players afterwards, as each of them would.

export const USERS = [
  { key: 'ada', email: 'ada@lanternfall.example', username: 'ada_quill', password: 'glow-worm-42' },
  { key: 'bo', email: 'bo@lanternfall.example', username: 'bo_wren', password: 'tidepool-sunrise' },
  { key: 'cy', email: 'cy@lanternfall.example', username: 'cy_moth', password: 'copper-kettle-7' },
  // Signs in with Discord: the old app has no password hash for her.
  { key: 'dee', email: 'dee@lanternfall.example', username: 'dee_fern', password: null },
];

// One profile per player. displayName, level and bio are public (other players see them);
// realName, birthDate and privateNotes are private (only the player sees them).
export const PROFILES = {
  ada: {
    displayName: 'Ada Quill', level: 31, bio: 'Draws the lighthouse maps.',
    realName: 'Ada Okafor-Lind', birthDate: new Date('1994-03-12T00:00:00Z'),
    privateNotes: 'Moved flats in May; please never show my city.',
  },
  bo: {
    displayName: 'Bo Wren', level: 12, bio: 'Tidepool fishing, mostly.',
    realName: 'Bodil Wrenfield', birthDate: new Date('2001-11-02T00:00:00Z'),
    privateNotes: null,
  },
  cy: {
    displayName: 'Cy Moth', level: 47, bio: 'Guild treasurer.',
    realName: 'Cyrus Mothersole', birthDate: new Date('1988-07-23T00:00:00Z'),
    privateNotes: 'Second account cy_moth_alt is mine too.',
  },
  dee: {
    displayName: 'Dee Fern', level: 5, bio: 'New here!',
    realName: 'Deirdre Fernsby', birthDate: new Date('2003-01-30T00:00:00Z'),
    privateNotes: 'Signed up through Discord.',
  },
};

/** Every private value in the seed, as text: none of these may be left readable after locking. */
export const privateTexts = () => Object.values(PROFILES).flatMap(p => [
  p.realName, p.birthDate.toISOString().slice(0, 10), p.privateNotes,
].filter(Boolean));

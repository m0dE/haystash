/** The page frame every screen uses. */
export function Shell({ title, children, wide }) {
  return (
    <main className={wide ? 'shell wide' : 'shell'}>
      <p className="brand">Notes</p>
      {title && <h1>{title}</h1>}
      {children}
    </main>
  );
}

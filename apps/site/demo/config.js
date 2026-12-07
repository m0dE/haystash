// Where the journal finds its Haystash project. The same files are served in two places:
//   /journal/  by haystash-db with HAYSTASH_EXAMPLES=1: the ordinary journal (email and password);
//   /demo/     on the Haystash website: the live demo, with throwaway accounts.
// An address is a path on this site, such as '/p/<ref>', or '' for this page's own origin. A
// project on another origin also needs its origin in index.html's connect-src.
export default {
  // The journal at /journal/ (or anywhere but /demo/): '' is the server that serves the page.
  address: '',
  // The live demo at /demo/: the hosted demo project, '/p/<ref>'. While empty, the demo page
  // says it is not set up yet.
  demoAddress: '/p/ghtsd887y6bu',
};

// Where Offline notes finds its Haystash project. The same files are served in two places:
//   /offline-notes/  by haystash-db with HAYSTASH_EXAMPLES=1: the ordinary example (email and
//                    password);
//   /offline-demo/   on the Haystash website: the live demo, with throwaway accounts.
// An address is a path on this site, such as '/p/<ref>', or '' for this page's own origin. The
// project must be on this page's origin: the service worker (sw.js) keeps the client it loads
// from the project's /sdk/, and index.html's connect-src is 'self'.
export default {
  // The example at /offline-notes/ (or anywhere but /offline-demo/): '' is the server that
  // serves the page.
  address: '',
  // The live demo at /offline-demo/: the hosted project "offline-demo", '/p/<ref>' (set up by
  // the production server scripts). While empty, the demo page says it is not set up yet.
  demoAddress: '/p/kc8ndg29q29g',
};

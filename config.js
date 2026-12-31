// Where the footprint + security-headers chapters ask for help.
// Those two checks cannot run from a browser page alone (the profile
// sites and target sites do not allow cross-origin reads), so they go
// through a small helper Worker. Source: worker/dossier-worker.js.
//
// Default: Ascend Security's public helper. Your username/domain is
// sent to ascendsecurity.co for those two chapters; Ascend stores
// nothing (brief in-memory rate-limit counts only). Every other
// chapter talks to its public source directly from your browser.
//
// Self-hosting? Deploy worker/dossier-worker.js on your own domain,
// put your origin here, e.g. "https://helper.example.com", and add
// that origin to the connect-src list in index.html.
// Set to "" to turn those two chapters off — they will report
// "unknown" and the grade will be capped, never guessed.
window.DOSSIER_HELPER = "https://ascendsecurity.co";

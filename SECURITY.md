# Security

Found a problem in The Dossier? Email **contact@ascendsecurity.co**
with what you found and how to reproduce it. Please don't test
against other people's accounts or domains without their permission.

Things we especially want to hear about:

- A check that reports "clean", "missing", or "not found" when it
  actually failed or was blocked. Unknown must stay unknown.
- A way to make the helper Worker fetch an arbitrary URL. It is
  allowlist-only by design and must never become an open proxy.
- Anything that leaks a query somewhere the page doesn't disclose,
  or shows a DMARC report address unmasked.
- Script injection through a username, domain, or API response.

The helper stores nothing and holds no secrets. The page holds no
keys. If you self-host, keep it that way.

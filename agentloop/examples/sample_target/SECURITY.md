# Sample Security Notes

Scope: local order, diagnostics, auth lookup, and admin session helpers.

- `restore_session` is normally called by internal admin RPC, which is expected to verify an HMAC before calling it. This assumption is NOT proven in this repository snapshot.
- Direct SQL strings, shell commands, and file paths derived from request parameters require review.

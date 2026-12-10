# Browser workbench

Open index.html from a trusted local copy, or publish the static artifact to
an authorized HTTPS host. No backend or external dependencies. The CSP denies
network connections. Files stay in the tab; no browser storage is used.

Import a chronological four-field JSONL file or paste records. For a supported
browser, choose Follow and explicitly select a dedicated local growing file;
it reads new bytes at EOF, detects many rewrites/truncation by suffix and size,
preserves partial lines, and never submits findings. File System Access is not
available in every browser and requires a secure context. Import and paste are
the fallback. Session caps and old timestamps are explicitly reported.
No raw auth messages, credentials, or arbitrary fields are accepted. Use
minimized, authorized input and verify the hosting origin before use.

To regenerate the self-contained artifact: python build.py. Test the engine
and bound content security policy: node --test browser.test.js. The interactive
file picker requires manual browser permission and is not tested by Node.

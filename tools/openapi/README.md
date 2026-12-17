# OpenAPI tools

Pinned Node.js tools for the admin API contract
(`dev-docs/contracts/admin-api/`) and the control plane link contract
(`dev-docs/contracts/control-plane-link/`). Owned by team 3.

`scripts/check openapi` installs them with `npm ci --ignore-scripts` (the
exact tree in `package-lock.json`, no install scripts) and runs the Redocly
CLI lint. To update Redocly, change the version in `package.json`, run
`npm install --ignore-scripts` here, and commit both files together with any
fixes the new version asks for.

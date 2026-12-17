# Shrike documentation

User documentation: how to install, configure and operate Shrike.

The default path comes first: install the package and it works. Every page
is written so that a devops person can follow it without reading the code.

## Operator guide

Read in this order:

1. Install. The public packages come with the first release; until then
   only the [internal capture package (Debian 12)](install-internal-deb.md)
   exists, for the benign lab and the honeypot, not for production.
2. [Configure](configure.md): the admin API, the default resources,
   changes, revisions and rollback, `shriked.yaml`.
3. [Read events](events.md): check that traffic is inspected, find and
   read events.
4. [Handle a false positive](false-positives.md): turn a flagged
   legitimate request into an exception.
5. [Go from detect to block](detect-to-block.md): switch to block mode,
   check, switch back.
6. [Troubleshoot](troubleshoot.md): daemon down, rejected changes, API
   errors, logs and metrics.

## Reference

- [The ML engine](ml-engine.md): model bundles, settings, metrics.
- [Admin API reference](api-reference.md): every operation, parameter,
  response and schema of the local admin API, generated from the contract.

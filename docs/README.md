# Shrike documentation

User documentation: how to install, configure and operate Shrike.

The default path comes first: install the package and it works. Every page
is written so that a devops person can follow it without reading the code.

## Operator guide

**Which install these pages assume.** The pages describe a Shrike with the
ML engine in site `default`, as the packages set it up
([Install](install.md)). The internal capture package instead runs a
no-op engine from `/etc/shrike/resources/capture.yaml` and records every
request. To follow the pages on it, switch it to the ML engine first:
[Configure, on the internal capture package](configure.md#on-the-internal-capture-package).

Read in this order:

1. [Install Shrike on Debian or Ubuntu](install.md): the packages, nginx,
   detect mode by default. For the benign lab and the honeypot, not for
   production: [the internal capture package (Debian 12)](install-internal-deb.md).
2. [Configure](configure.md): the admin API, the default resources,
   changes, revisions and rollback, `shriked.yaml`.
3. [Read events](events.md): check that traffic is inspected, find and
   read events.
4. [Handle a false positive](false-positives.md): turn a flagged
   legitimate request into an exception.
5. [Go from detect to block](detect-to-block.md): switch to block mode,
   check, switch back.
6. [Troubleshoot](troubleshoot.md): daemon down, rejected changes, API
   errors, the control plane link, logs and metrics.
7. [Attach to a control plane](control-plane.md): the enrolment
   snippet, the link's status, proxy and CA, delivered resources,
   rollback, detaching, decommissioning.
8. Upgrade: [the packages](install.md#upgrade),
   [the internal capture package](install-internal-deb.md#upgrade).

## Reference

- [The ML engine](ml-engine.md): model bundles, settings, metrics.
- [The rules engine](rules-engine.md): script uploads and loader
  variables, detect mode only.
- [Admin API reference](api-reference.md): every operation, parameter,
  response and schema of the local admin API, generated from the contract.

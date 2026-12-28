// Package delivery holds what the control plane needs to know what to
// deliver to each instance (C10 "Configuration delivery"): config set
// files and their check against the C3 resource schemas, label
// selectors, bundle building, and the artifact directory. Everything but
// the artifact directory is pure; the store (internal/store) keeps config
// sets and the desired bundle of every instance and calls Build.
// See dev-docs/control-plane.md, "Config sets and bundles".
package delivery

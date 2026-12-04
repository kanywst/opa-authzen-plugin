// Project-specific settings for the docs site. The rest of website/ is the shared
// template from dyokto/.github docs-site/; see site.config.example.mjs there.
export default {
  owner: 'dyokto',
  name: 'opa-authzen-plugin',
  license: 'Apache-2.0',
  description:
    "OPA extended with the OpenID AuthZEN Authorization API 1.0: evaluation, batch, search and PDP metadata endpoints on OPA's own server.",
  tagline: ['OPA, serving', 'the AuthZEN API.'],
  pitch:
    "opa-authzen-plugin is OPA with a plugin that serves the OpenID AuthZEN Authorization API 1.0 on OPA's own HTTP server: access evaluation, batch evaluations, subject, resource and action search, and PDP metadata. Your Rego policy decides; any AuthZEN PEP can ask. It is not a gateway or a sidecar in front of OPA.",
  facts: ['Go', 'one static binary', 'AuthZEN 1.0', 'Apache-2.0'],
  status: {
    label: 'Pre-1.0 (v0.13.0).',
    text: 'The Authorization API is final at 1.0; the Obligations Core and the Access Request and Approval profile it supports opt-in are Draft 1 and can still change.',
  },
  primaryDoc: { slug: 'configuration', label: 'Configuration' },
  verify:
    'Each release has a cosign-signed checksums.txt and an SPDX SBOM; each image is cosign-signed by digest and carries an SBOM and SLSA provenance.',
  pages: [
    { src: 'docs/quickstart.md', slug: 'quickstart' },
    { src: 'README.md', slug: 'overview', title: 'Overview' },
    { src: 'docs/configuration.md', slug: 'configuration', group: 'Guides' },
    { src: 'docs/gateways.md', slug: 'gateways', title: 'API gateways', group: 'Guides' },
    { src: 'docs/docker.md', slug: 'docker', title: 'Docker and Kubernetes', group: 'Guides' },
    { src: 'docs/api.md', slug: 'api', title: 'API reference', group: 'Reference' },
    { src: 'example/README.md', slug: 'examples', title: 'Examples', label: 'Overview', group: 'Examples' },
    { src: 'example/abac/README.md', slug: 'examples/abac', group: 'Examples' },
    { src: 'example/todo/README.md', slug: 'examples/todo', group: 'Examples' },
    { src: 'example/envoy-gateway/README.md', slug: 'examples/envoy-gateway', group: 'Examples' },
    { src: 'example/kubernetes/README.md', slug: 'examples/kubernetes', title: 'Kubernetes', group: 'Examples' },
    { src: 'interop/todo/README.md', slug: 'interop-todo', title: 'Interop Todo PDP', group: 'Examples' },
    { src: 'CHANGELOG.md', slug: 'changelog', group: 'Project' },
    { src: 'RELEASE.md', slug: 'release', title: 'Releases and verification', group: 'Project' },
    { src: 'SECURITY.md', slug: 'security', title: 'Security policy', group: 'Project' },
    { src: 'CONTRIBUTING.md', slug: 'contributing', title: 'Contributing', group: 'Project' },
    { src: 'CODE_OF_CONDUCT.md', slug: 'code-of-conduct', title: 'Code of conduct', group: 'Project' },
  ],
  collapsed: ['Examples'],
  quickstart: {
    setup: 'CGO_ENABLED=0 go build -o bin/ ./cmd/opa-authzen-plugin',
    path: ['bin'],
    replace: [[/\b\d+\.\d+\.\d+\b/g, 'X.Y.Z']],
  },
};

// Single source for <Term> tooltips, the /glossary page and its Markdown twin.
// Definitions: one plain-English sentence. Links: English Wikipedia when an
// article exists, otherwise the official spec (all checked to return 200).
export interface GlossaryEntry {
  term: string;
  definition: string;
  href: string;
}

const WP = "https://en.wikipedia.org/wiki/";

export const GLOSSARY = {
  allowlist: {
    term: "Allowlist",
    definition: "A list of things that are explicitly permitted; anything not on it is blocked.",
    href: `${WP}Whitelist`,
  },
  autorun: {
    term: "Auto-run file",
    definition:
      "A file that makes a tool run a program on its own when you open, clone or install a project, such as an agent hook or a folder-open task.",
    href: "/commands/autorun/",
  },
  baseline: {
    term: "Baseline",
    definition:
      "A saved snapshot of findings you have already reviewed, so later scans report only new ones.",
    href: "/commands/secrets/",
  },
  "build-context": {
    term: "Build context",
    definition:
      "The folder of files Docker sends to the builder; COPY and ADD can only read from it, and .dockerignore leaves files out.",
    href: "https://docs.docker.com/build/concepts/context/",
  },
  ca: {
    term: "CA / root certificate",
    definition:
      "A certificate authority vouches for the certificates that HTTPS uses; a root certificate is the trusted key at the top of that chain.",
    href: `${WP}Certificate_authority`,
  },
  cbom: {
    term: "CBOM",
    definition:
      "A cryptography bill of materials: an inventory of the encryption algorithms and keys a system uses.",
    href: "https://cyclonedx.org/capabilities/cbom/",
  },
  cicd: {
    term: "CI/CD",
    definition:
      "Continuous integration and delivery: automated pipelines that test, build and ship code on every change.",
    href: `${WP}CI/CD`,
  },
  cve: {
    term: "CVE",
    definition:
      "A public ID, such as CVE-2024-1234, given to a known security vulnerability so everyone refers to the same bug.",
    href: `${WP}Common_Vulnerabilities_and_Exposures`,
  },
  cyclonedx: {
    term: "CycloneDX",
    definition: "An open standard file format for SBOMs and other software security inventories.",
    href: "https://cyclonedx.org",
  },
  "default-branch": {
    term: "Default branch",
    definition: "The branch a repository opens on and merges into by default, usually main.",
    href: "https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-branches-in-your-repository/changing-the-default-branch",
  },
  dockerfile: {
    term: "Dockerfile",
    definition: "A text file of step-by-step instructions that builds a container image.",
    href: "https://docs.docker.com/reference/dockerfile/",
  },
  egress: {
    term: "Egress",
    definition:
      "Network traffic leaving your machine; egress filtering decides which outbound connections are allowed.",
    href: `${WP}Egress_filtering`,
  },
  entropy: {
    term: "Entropy",
    definition:
      "A measure of randomness; long, highly random strings are a common sign of a secret key or token.",
    href: `${WP}Entropy_(information_theory)`,
  },
  "env-var": {
    term: "Environment variable",
    definition:
      "A named value (like AWS_SECRET_ACCESS_KEY) that a program reads from its surroundings; secrets are often passed this way.",
    href: `${WP}Environment_variable`,
  },
  "exit-code": {
    term: "Exit code",
    definition:
      "The number a command returns when it finishes; 0 means success, and anything else makes a CI step fail.",
    href: `${WP}Exit_status`,
  },
  fork: {
    term: "Fork",
    definition: "A copy of someone else's repository under your own account, used to propose changes or start a separate project.",
    href: `${WP}Fork_(software_development)`,
  },
  "github-actions": {
    term: "GitHub Actions",
    definition: "GitHub's built-in CI/CD service, configured by YAML workflow files in .github/workflows/.",
    href: `${WP}GitHub_Actions`,
  },
  "git-hook": {
    term: "Pre-commit hook",
    definition: "A script Git runs automatically before each commit, which can stop the commit if a check fails.",
    href: "https://git-scm.com/docs/githooks",
  },
  hndl: {
    term: "Harvest now, decrypt later",
    definition:
      "Recording encrypted traffic today in order to decrypt it once quantum computers are strong enough.",
    href: `${WP}Harvest_now,_decrypt_later`,
  },
  kubernetes: {
    term: "Kubernetes",
    definition: "An open-source system that runs and manages containerised applications across many machines.",
    href: `${WP}Kubernetes`,
  },
  lockfile: {
    term: "Lockfile",
    definition:
      "A file such as package-lock.json or Cargo.lock that pins the exact version of every dependency a project installs.",
    href: "https://docs.npmjs.com/cli/configuring-npm/package-lock-json",
  },
  mcp: {
    term: "MCP",
    definition:
      "Model Context Protocol: an open standard that lets AI assistants use external tools and data through \"MCP servers\".",
    href: "https://modelcontextprotocol.io",
  },
  mitm: {
    term: "MITM / TLS interception",
    definition:
      "Decrypting HTTPS traffic between a program and a server so its contents can be inspected, using a certificate the program trusts.",
    href: `${WP}TLS_interception`,
  },
  mlkem: {
    term: "ML-KEM / X25519MLKEM768",
    definition:
      "ML-KEM (formerly Kyber) is a NIST-standardised post-quantum key exchange; X25519MLKEM768 pairs it with classic X25519 in TLS.",
    href: `${WP}Kyber`,
  },
  monorepo: {
    term: "Monorepo",
    definition: "One repository that holds several projects or packages, built and versioned together.",
    href: `${WP}Monorepo`,
  },
  networkpolicy: {
    term: "NetworkPolicy",
    definition: "A Kubernetes rule that limits which pods may talk to each other and to the outside network.",
    href: "https://kubernetes.io/docs/concepts/services-networking/network-policies/",
  },
  openvex: {
    term: "OpenVEX",
    definition: "An open, minimal file format for VEX statements that scanners such as Trivy and Grype can read.",
    href: "https://github.com/openvex/spec",
  },
  "osi-license": {
    term: "OSI-approved license",
    definition: "An open-source license the Open Source Initiative has reviewed and listed, such as MIT, Apache-2.0 or GPL-3.0.",
    href: "https://opensource.org/licenses",
  },
  osv: {
    term: "OSV",
    definition:
      "Open Source Vulnerabilities: an open database of known vulnerabilities in open-source packages, gathered from GitHub, PyPI, Go, RustSec and others. CapyShield keeps its own copy.",
    href: "https://osv.dev/",
  },
  owasp: {
    term: "OWASP",
    definition:
      "The Open Worldwide Application Security Project: a nonprofit that publishes free security standards such as the OWASP Top 10.",
    href: `${WP}OWASP`,
  },
  pii: {
    term: "PII",
    definition:
      "Personally identifiable information: data such as email addresses or ID numbers that can identify a person.",
    href: `${WP}Personal_data`,
  },
  pinning: {
    term: "SHA pinning",
    definition:
      "Referring to a third-party action or image by its full commit hash or digest instead of a tag, so its code can't change under you.",
    href: "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions",
  },
  pqc: {
    term: "Post-quantum cryptography",
    definition: "Encryption designed to stay secure even against future quantum computers.",
    href: `${WP}Post-quantum_cryptography`,
  },
  "prompt-injection": {
    term: "Prompt injection",
    definition:
      "Hidden instructions in text an AI reads, such as a web page, issue or README, that trick it into doing something its user didn't ask for.",
    href: `${WP}Prompt_injection`,
  },
  proxy: {
    term: "Proxy",
    definition:
      "A program that sits between an application and the internet and relays its connections, so it can see and control them.",
    href: `${WP}Proxy_server`,
  },
  purl: {
    term: "PURL",
    definition: "A package URL: a standard string such as pkg:npm/lodash@4.17.21 that identifies one package version.",
    href: "https://github.com/package-url/purl-spec",
  },
  rbac: {
    term: "RBAC",
    definition: "Role-based access control: permissions are granted to roles, and people or services are given roles.",
    href: `${WP}Role-based_access_control`,
  },
  reachability: {
    term: "Reachability",
    definition:
      "Whether your production code actually imports the vulnerable package, which tells you if a CVE can affect you.",
    href: "/how-it-works/#triage-decision",
  },
  sarif: {
    term: "SARIF",
    definition: "A standard JSON format for the results of code-analysis tools, which GitHub code scanning can display.",
    href: "https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html",
  },
  sbom: {
    term: "SBOM",
    definition: "A software bill of materials: a list of every component and dependency inside a piece of software.",
    href: `${WP}Software_bill_of_materials`,
  },
  scorecard: {
    term: "OpenSSF Scorecard",
    definition:
      "An automated check that rates how an open-source project is run (code review, pinned dependencies, branch protection and more) from 0 to 10.",
    href: "https://scorecard.dev/",
  },
  secret: {
    term: "Secret",
    definition:
      "A password, API key, token or private key that grants access; a leaked one lets anyone who finds it act as you.",
    href: "/commands/secrets/",
  },
  slsa: {
    term: "SLSA provenance",
    definition: "A signed record of how, and from which source, a software release was built.",
    href: "https://slsa.dev/spec/v1.0/provenance",
  },
  sni: {
    term: "SNI",
    definition:
      "Server Name Indication: the host name a program sends unencrypted at the start of an HTTPS connection.",
    href: `${WP}Server_Name_Indication`,
  },
  spdx: {
    term: "SPDX",
    definition: "An open standard (ISO/IEC 5962) file format for SBOMs and software license information.",
    href: `${WP}Software_Package_Data_Exchange`,
  },
  tls: {
    term: "TLS",
    definition: "Transport Layer Security: the encryption behind HTTPS that protects data travelling over a network.",
    href: `${WP}Transport_Layer_Security`,
  },
  vex: {
    term: "VEX",
    definition:
      "Vulnerability Exploitability eXchange: a statement of whether a known vulnerability actually affects your software.",
    href: "https://www.cisa.gov/resources-tools/resources/minimum-requirements-vulnerability-exploitability-exchange-vex",
  },
  "zero-trust": {
    term: "Zero trust",
    definition: "A security approach where nothing is allowed by default and every connection must be explicitly permitted.",
    href: `${WP}Zero_trust_architecture`,
  },
} satisfies Record<string, GlossaryEntry>;

export type TermId = keyof typeof GLOSSARY;

export const isExternal = (href: string) => /^https?:/.test(href);

/** Glossary as Markdown, for the /glossary page's .md twin and llms-full.txt. */
export function glossaryMarkdown(site: string) {
  return Object.values(GLOSSARY)
    .sort((a, b) => a.term.localeCompare(b.term))
    .map((e) => `- **${e.term}**: ${e.definition} ([learn more](${isExternal(e.href) ? e.href : site + e.href}))`)
    .join("\n");
}

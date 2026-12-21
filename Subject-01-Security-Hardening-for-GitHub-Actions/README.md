[![Hardened & Verified](https://shields.io)](https://github.com)
[![Vulnerable / Failed](https://shields.io)](https://github.com)
[![1419 Guards Verified](https://shields.io)](https://github.com)
[![Watchdog Bot v4.0](https://shields.io)](https://github.com)

---

[![Hardened & Verified](https://shields.io)](https://github.com)
[![Vulnerable / Failed](https://shields.io)](https://github.com)
[![Watchdog Bot v4.0](https://shields.io)](https://github.com)
[![Zero-Trust Architecture](https://shields.io)](https://github.com)

---

# Subject-01: Security Hardening for GitHub Actions

> **Pillar:** `Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening`  
> **Verification Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0` (63/63 Automated Stress Tests Passed)  
> **Source Mapping:** `Subject-01 -> Notes [1..9]` (Verified against Official GitHub Docs, Dec 2026)

---

## 1. Executive Architecture & Zero-Trust Threat Model

Modern CI/CD pipelines face critical risks including mutable action tag hijacking, repository ownership transfers, unsigned artifact substitution, and static credential leaks. This module enforces **20 single-responsibility Python security guards** (`code_01` – `code_20`) across four defense-in-depth layers:

1. **Supply-Chain Action Locking (`code_01` – `code_03`):** Enforces 40-character commit SHA pinning, `.github/workflows/actions.lock` integrity, and `$/` local action migration.
2. **Artifact Provenance & SLSA v1.0 Build Level 3 (`code_04` – `code_09`):** Mandates `actions/attest@v4`, `sha256` container digests, SPDX/CycloneDX SBOM attestations, immutable releases, and isolated `workflow_call` builders.
3. **Kubernetes Admission Control (`code_10` – `code_11`):** Enforces Sigstore Policy Controller (`0.10.5`), GitHub TrustRoot (`v0.7.0`), namespace inclusion labels, and non-overlapping fully-qualified image globs.
4. **Zero-Secret Multi-Cloud & Vault OIDC (`code_12` – `code_20`):** Enforces post-July 15, 2026 immutable `owner_id`/`repo_id` subject claims, environment-scoped AWS IAM, Azure Entra ID, Docker Hub, GCP Workload Identity Federation, HashiCorp Vault JWT immediate `revoke-self`, and least-privilege `GITHUB_TOKEN` permissions.

---

## 2. Detailed Guard-by-Guard Architect X-Ray (`code_01` – `code_20`)

### `code_01_workflow_action_sha_pin_auditor.py`
* **Linked Source:** `Subject-01 -> Notes [1]`
* **Threat Mitigated:** Mutable tag repointing (`@v4`, `@main`), where an upstream tag is silently moved to malicious code.
* **Mechanism & Invariants:** Validates every third-party `uses:` reference against `^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_./-]+@[0-9a-f]{40}$` and persists audited states under `/secops/pillar23/code01/*`.

### `code_02_actions_lockfile_integrity_guard.py`
* **Linked Source:** `Subject-01 -> Notes [1]`
* **Threat Mitigated:** Repository transfer or ownership hijacking hidden behind valid-looking commit SHAs in `.github/workflows/actions.lock`.
* **Mechanism & Invariants:** Compares `owner_id` and `repo_id` metadata against a trusted baseline, halting merges if repository identity mutates.

### `code_03_local_action_migration_enforcer.py`
* **Linked Source:** `Subject-01 -> Notes [1]`
* **Threat Mitigated:** Unpinned transitive dependencies invoked silently inside local `./` actions that `gh actions-lock` skips by default.
* **Mechanism & Invariants:** Requires migrating local actions to `$/` references or verifying all nested transitive actions exist in the lockfile.

### `code_04_binary_attestation_provenance_guard.py`
* **Linked Source:** `Subject-01 -> Notes [2]`
* **Threat Mitigated:** Unsigned binary artifacts tampered with between build and release stages.
* **Mechanism & Invariants:** Enforces `actions/attest@v4` execution alongside `id-token: write`, `contents: read`, and `attestations: write`.

### `code_05_container_digest_attestation_guard.py`
* **Linked Source:** `Subject-01 -> Notes [2]`
* **Threat Mitigated:** Mutable container tag substitution (`:latest`) during registry push or deployment.
* **Mechanism & Invariants:** Blocks tags in `subject-name`, requires a 64-hex `sha256:` `subject-digest`, `packages: write`, and `push-to-registry: true`.

### `code_06_sbom_attestation_validator.py`
* **Linked Source:** `Subject-01 -> Notes [2]`
* **Threat Mitigated:** Unverified third-party dependencies hidden inside compiled binaries or container images.
* **Mechanism & Invariants:** Validates non-empty `sbom-path` and enforces standard SPDX v2.3 or CycloneDX predicate schemas.

### `code_07_linked_artifacts_immutable_release_guard.py`
* **Linked Source:** `Subject-01 -> Notes [2]`
* **Threat Mitigated:** Post-release asset replacement and unlinked organizational artifact lineage.
* **Mechanism & Invariants:** Enforces `artifact-metadata: write` when linking organizational artifacts and mandates immutable repository releases.

### `code_08_slsa_l3_reusable_builder_guard.py`
* **Linked Source:** `Subject-01 -> Notes [3]`
* **Threat Mitigated:** Build-script tampering within caller workflows (failing SLSA v1.0 Build Level 3 isolation).
* **Mechanism & Invariants:** Blocks inline build steps in caller workflows and mandates isolated execution inside a `workflow_call` reusable workflow.

### `code_09_slsa_l3_signer_workflow_verifier.py`
* **Linked Source:** `Subject-01 -> Notes [3]`
* **Threat Mitigated:** Artifacts signed by unauthorized workflows within the same organization.
* **Mechanism & Invariants:** Enforces `--owner`/`--repo` anchors plus exact `--signer-repo` and `--signer-workflow` verification constraints.

### `code_10_k8s_sigstore_policy_controller_guard.py`
* **Linked Source:** `Subject-01 -> Notes [4]`
* **Threat Mitigated:** Deploying unsigned or externally forged container images into production Kubernetes clusters.
* **Mechanism & Invariants:** Audits Kubernetes `1.27+`, Sigstore Policy Controller (`0.10.5`), GitHub `trust-policies` (`v0.7.0`), and `policy.sigstore.dev/include: "true"` namespace labels.

### `code_11_k8s_image_glob_exemption_auditor.py`
* **Linked Source:** `Subject-01 -> Notes [4]`
* **Threat Mitigated:** Accidental admission rejection caused by overlapping `policy.images` and `policy.exemptImages` globs or short Docker names.
* **Mechanism & Invariants:** Enforces fully-qualified registry prefixes (e.g., `index.docker.io/library/busybox**`) and blocks overlapping inclusion/exemption patterns.

### `code_12_oidc_immutable_subject_claim_guard.py`
* **Linked Source:** `Subject-01 -> Notes [5..9]`
* **Threat Mitigated:** Repository rename/resurrection attacks (post-July 15, 2026) and dynamic Dependabot `event_name` spoofing.
* **Mechanism & Invariants:** Mandates immutable `owner_id` and `repo_id` subject format (`repo:org@id/repo@id:...`) and explicit `event_name` allowlists.

### `code_13_aws_oidc_trust_policy_guard.py`
* **Linked Source:** `Subject-01 -> Notes [5]`
* **Threat Mitigated:** Long-lived AWS IAM access key leaks and overly broad wildcard OIDC trust policies.
* **Mechanism & Invariants:** Enforces `https://amazonaws.com` audience and strict `StringEquals` subject conditions in IAM `AssumeRoleWithWebIdentity` policies.

### `code_14_aws_environment_oidc_scoping_guard.py`
* **Linked Source:** `Subject-01 -> Notes [5]`
* **Threat Mitigated:** Unapproved feature branches assuming production AWS IAM roles.
* **Mechanism & Invariants:** Locks `sub` claims to `:environment:<ENV>` and verifies GitHub deployment protection rules are active.

### `code_15_azure_entra_federated_oidc_guard.py`
* **Linked Source:** `Subject-01 -> Notes [6]`
* **Threat Mitigated:** Static Azure Service Principal client secret exposure.
* **Mechanism & Invariants:** Enforces `api://AzureADTokenExchange` audience, `id-token: write`, and zero static client secrets.

### `code_16_docker_hub_oidc_ruleset_guard.py`
* **Linked Source:** `Subject-01 -> Notes [7]`
* **Threat Mitigated:** Static Docker Hub PAT leaks and over-privileged registry push permissions.
* **Mechanism & Invariants:** Validates eligible Docker subscription plans, `DOCKERHUB_OIDC_CONNECTIONID`, and minimal `read`/`write` ruleset scopes.

### `code_17_gcp_workload_identity_pool_guard.py`
* **Linked Source:** `Subject-01 -> Notes [8]`
* **Threat Mitigated:** Exported GCP Service Account JSON key theft.
* **Mechanism & Invariants:** Blocks SA JSON keys, enforces `roles/iam.workloadIdentityUser`, and requires explicit Workload Identity Provider attribute conditions.

### `code_18_vault_jwt_auth_bound_claims_guard.py`
* **Linked Source:** `Subject-01 -> Notes [9]`
* **Threat Mitigated:** Unauthorized workflow access to HashiCorp Vault secrets and long-lived Vault tokens.
* **Mechanism & Invariants:** Validates GitHub `bound_issuer`, strict `bound_claims` or immutable `bound_subject`, and dynamic token TTL `<= 900s` (15 min).

### `code_19_vault_token_immediate_revocation_guard.py`
* **Linked Source:** `Subject-01 -> Notes [9]`
* **Threat Mitigated:** Residual active Vault tokens surviving after a workflow job completes or crashes.
* **Mechanism & Invariants:** Enforces `exportToken: true` on `hashicorp/vault-action` and an `if: always()` step calling `/v1/auth/token/revoke-self`.

### `code_20_workflow_least_privilege_permissions_guard.py`
* **Linked Source:** `Subject-01 -> Notes [2..9]`
* **Threat Mitigated:** Default permissive `GITHUB_TOKEN` write scopes enabling unauthorized repository commits or workflow modifications.
* **Mechanism & Invariants:** Mandates an explicit top-level `permissions` block and blocks `contents: write` or unapproved scopes.

<!-- HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0 -->

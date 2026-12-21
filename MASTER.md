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

# Pillar-23: GitHub Actions CI/CD Pipeline Hardening — Master Index

> **Repository:** `Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening`  
> **Architecture Standard:** Zero-Trust Supply Chain, SLSA v1.0 Build Level 3 & Multi-Cloud OIDC  
> **Verification Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0`

---

## 1. Repository Architecture & Subject Index

| Subject Folder | Core Security Domains | Guards Count | Verification |
| :--- | :--- | :---: | :---: |
| [`Subject-01-Security-Hardening-for-GitHub-Actions`](./Subject-01-Security-Hardening-for-GitHub-Actions) | Action SHA Pinning, `.github/workflows/actions.lock`, Artifact Attestations & SBOM, SLSA L3 Reusable Builders, K8s Sigstore Admission Control, Multi-Cloud OIDC (AWS, Azure, Docker, GCP, Vault) | `20` (`code_01` – `code_20`) | `63/63 Passed` |

---

## 2. Subject-01 Quick Navigation (`code_01` – `code_20`)

* **Supply-Chain Action Locking (`Notes [1]`):**
  * `code_01_workflow_action_sha_pin_auditor.py` — Enforces 40-char commit SHA pinning over mutable tags.
  * `code_02_actions_lockfile_integrity_guard.py` — Guards `.github/workflows/actions.lock` against manual edits and `owner_id`/`repo_id` hijacking.
  * `code_03_local_action_migration_enforcer.py` — Validates `$/` local action migration and transitive lockfile coverage.
* **Artifact Attestations & SBOM Provenance (`Notes [2]`):**
  * `code_04_binary_attestation_provenance_guard.py` — Enforces `actions/attest@v4` with least-privilege OIDC/attestation scopes.
  * `code_05_container_digest_attestation_guard.py` — Mandates immutable `sha256` digests and `push-to-registry: true`.
  * `code_06_sbom_attestation_validator.py` — Validates SPDX v2.3 and CycloneDX SBOM attestations via `sbom-path`.
  * `code_07_linked_artifacts_immutable_release_guard.py` — Enforces `artifact-metadata: write` and immutable repository releases.
* **SLSA v1.0 Build Level 3 (`Notes [3]`):**
  * `code_08_slsa_l3_reusable_builder_guard.py` — Enforces isolated `workflow_call` reusable builders over inline caller builds.
  * `code_09_slsa_l3_signer_workflow_verifier.py` — Validates `--owner`/`--repo`, `--signer-repo`, and `--signer-workflow` constraints.
* **Kubernetes Admission Control (`Notes [4]`):**
  * `code_10_k8s_sigstore_policy_controller_guard.py` — Audits Sigstore Policy Controller (`0.10.5`), GitHub TrustRoot (`v0.7.0`), and namespace labels.
  * `code_11_k8s_image_glob_exemption_auditor.py` — Enforces fully-qualified registry globs and blocks `policy.images` vs `exemptImages` overlaps.
* **Zero-Secret Multi-Cloud & Vault OIDC (`Notes [5..9]`):**
  * `code_12_oidc_immutable_subject_claim_guard.py` — Enforces post-July 15, 2026 `owner_id`/`repo_id` immutable `sub` claims and explicit `event_name` allowlists.
  * `code_13_aws_oidc_trust_policy_guard.py` — Enforces `https://amazonaws.com` audience and strict IAM trust policy conditions.
  * `code_14_aws_environment_oidc_scoping_guard.py` — Locks production AWS roles to `:environment:<ENV>` with deployment protection rules.
  * `code_15_azure_entra_federated_oidc_guard.py` — Enforces `api://AzureADTokenExchange` audience and blocks static client secrets.
  * `code_16_docker_hub_oidc_ruleset_guard.py` — Audits Docker Hub OIDC connections (`DOCKERHUB_OIDC_CONNECTIONID`) and `read`/`write` scopes.
  * `code_17_gcp_workload_identity_pool_guard.py` — Blocks SA JSON keys; enforces `roles/iam.workloadIdentityUser` and attribute conditions.
  * `code_18_vault_jwt_auth_bound_claims_guard.py` — Validates HashiCorp Vault `auth/jwt` issuer, `bound_claims`/`bound_subject`, and short TTL (`<= 900s`).
  * `code_19_vault_token_immediate_revocation_guard.py` — Mandates `exportToken: true` and `if: always()` revocation via `/v1/auth/token/revoke-self`.
  * `code_20_workflow_least_privilege_permissions_guard.py` — Blocks default `write-all` and `contents: write` across workflows.

---

## 3. Execution & Verification Contract

Every module in this repository implements a uniform Zero-Trust contract:
1. **Account Lock (`verify_account_lock`):** Halts execution immediately on unexpected AWS account IDs.
2. **Least-Privilege IAM (`LEAST_PRIVILEGE_POLICY`):** Scopes permissions strictly to target parameter paths or OIDC role prefixes.
3. **Deterministic Teardown (`cleanup_resources`):** Reverses all state mutations cleanly after execution or testing.

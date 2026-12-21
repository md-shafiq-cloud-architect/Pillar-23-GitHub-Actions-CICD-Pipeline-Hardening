# Subject-01: Security Hardening for GitHub Actions

> **Pillar:** `Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening`  
> **Verification Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0` (63/63 Automated Stress Tests Passed)  
> **Source Mapping:** `Subject-01 -> Notes [1..9]` (Verified against Official GitHub Docs, Dec 2026)

---

## 1. Executive Architecture & Zero-Trust Threat Model

Modern CI/CD pipelines are prime targets for supply-chain compromises, mutable tag hijacking, unsigned artifact substitution, and static credential exfiltration. This subject implements **20 single-responsibility Python security guards** (`code_01` through `code_20`) enforcing defense-in-depth across four architectural layers:

* **Layer 1 (Supply Chain):** Full 40-char Commit SHA, `.github/workflows/actions.lock` Integrity, `$/` Local Path Migration.
* **Layer 2 (Provenance & SLSA L3):** `actions/attest@v4` (Binary & Container SHA256), SPDX & CycloneDX SBOM Attestations, Isolated Reusable Workflows (`workflow_call`), Immutable Releases & Artifact Metadata.
* **Layer 3 (K8s Admission):** Sigstore Policy Controller (`v0.10.5`) + GitHub TrustRoot (`v0.7.0`), Strict Image Glob Rules.
* **Layer 4 (Zero-Secret Multi-Cloud OIDC):** Immutable OIDC Sub (`owner_id` & `repo_id`), AWS IAM, Azure Entra ID, GCP WIF, Docker Hub, HashiCorp Vault JWT + Immediate `revoke-self`.

### Core Security Invariants Built Into Every Guard
* **Account & Tenant Lock (`verify_account_lock`):** Blocks rogue execution outside `EXPECTED_ACCOUNT_ID = "123456789012"`.
* **Least-Privilege IAM Policy (`LEAST_PRIVILEGE_POLICY`):** Scopes AWS SSM/IAM permissions strictly to `/secops/pillar23/codeXX/*` or `github-oidc-*`.
* **Deterministic Reversibility (`cleanup_resources`):** Tracks created state in `CREATED_RESOURCES` and performs reverse-order teardown.

---

## 2. Guard Inventory & Source Note Traceability

| Code File | Security Control Domain | Linked Notes | Enforced Policy / Technical Invariant |
| :--- | :--- | :--- | :--- |
| `code_01_workflow_action_sha_pin_auditor.py` | Action SHA Pinning | `Notes [1]` | Rejects mutable tags (`@v4`, `@main`); mandates 40-char commit SHA. |
| `code_02_actions_lockfile_integrity_guard.py` | Lockfile Integrity | `Notes [1]` | Audits `.github/workflows/actions.lock` and blocks `owner_id`/`repo_id` hijacks. |
| `code_03_local_action_migration_enforcer.py` | Local Action Migration | `Notes [1]` | Blocks unmigrated `./` actions with unlocked transitive dependencies; favors `$/`. |
| `code_04_binary_attestation_provenance_guard.py` | Binary Provenance | `Notes [2]` | Enforces `actions/attest@v4` with `id-token: write` and `attestations: write`. |
| `code_05_container_digest_attestation_guard.py` | Container Attestation | `Notes [2]` | Requires `sha256` digest (no mutable tags), `packages: write`, `push-to-registry: true`. |
| `code_06_sbom_attestation_validator.py` | SBOM Provenance | `Notes [2]` | Validates SPDX v2.3 / CycloneDX SBOM predicates via `sbom-path`. |
| `code_07_linked_artifacts_immutable_release_guard.py` | Immutable Releases | `Notes [2]` | Enforces `artifact-metadata: write` for org linking and immutable releases. |
| `code_08_slsa_l3_reusable_builder_guard.py` | SLSA v1.0 Build L3 | `Notes [3]` | Prohibits inline caller build steps; mandates `workflow_call` isolation. |
| `code_09_slsa_l3_signer_workflow_verifier.py` | Trusted Signer Policy | `Notes [3]` | Enforces `--owner`/`--repo`, `--signer-repo`, and `--signer-workflow` verification. |
| `code_10_k8s_sigstore_policy_controller_guard.py` | K8s Admission Control | `Notes [4]` | Validates K8s `1.27+`, Sigstore `0.10.5`, TrustRoot `v0.7.0`, and namespace label. |
| `code_11_k8s_image_glob_exemption_auditor.py` | Image Glob Hygiene | `Notes [4]` | Enforces fully-qualified registry domains and blocks `policy.images` vs `exemptImages` overlaps. |
| `code_12_oidc_immutable_subject_claim_guard.py` | Immutable OIDC Claims | `Notes [5..9]` | Enforces post-July 15, 2026 `owner_id`/`repo_id` `sub` claims and explicit `event_name` lists. |
| `code_13_aws_oidc_trust_policy_guard.py` | AWS IAM OIDC Trust | `Notes [5]` | Enforces `https://amazonaws.com` audience and blocks wildcard `sub` trust policies. |
| `code_14_aws_environment_oidc_scoping_guard.py` | AWS Env OIDC Lock | `Notes [5]` | Mandates `:environment:<ENV>` scoping and GitHub deployment protection rules. |
| `code_15_azure_entra_federated_oidc_guard.py` | Azure Entra OIDC | `Notes [6]` | Enforces `api://AzureADTokenExchange` audience and blocks static client secrets. |
| `code_16_docker_hub_oidc_ruleset_guard.py` | Docker Hub OIDC | `Notes [7]` | Validates eligible Docker plans, `DOCKERHUB_OIDC_CONNECTIONID`, and `read`/`write` scopes. |
| `code_17_gcp_workload_identity_pool_guard.py` | GCP WIF Federation | `Notes [8]` | Blocks SA JSON keys; enforces `roles/iam.workloadIdentityUser` and attribute conditions. |
| `code_18_vault_jwt_auth_bound_claims_guard.py` | Vault JWT Auth | `Notes [9]` | Enforces GitHub issuer, `bound_claims`/`bound_subject`, and `<= 900s` TTL. |
| `code_19_vault_token_immediate_revocation_guard.py` | Vault Token Revoke | `Notes [9]` | Mandates `exportToken: true` and `if: always()` calling `/v1/auth/token/revoke-self`. |
| `code_20_workflow_least_privilege_permissions_guard.py` | Token Least Privilege | `Notes [2..9]` | Blocks default `write-all` and `contents: write`; enforces minimal explicit scopes. |

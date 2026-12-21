# Topic: SLSA Level 3 Trusted Signer Repository and Workflow Verifier
# Keywords/Synonyms: gh attestation verify, signer-repo, signer-workflow, reusable workflow provenance
# Cloud, Pillar & Subject: Multi-Cloud (AWS/GitHub), Pillar-23-GitHub-Actions-CICD-Pipeline-Hardening, Subject-01-Security-Hardening-for-GitHub-Actions
# Linked Notes: Subject-01 -> Notes [3]

import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SlsaSignerVerificationSSM",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/secops/pillar23/code09/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    account_id = client.get_caller_identity()["Account"]
    if account_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account_id}")
    return account_id

def verify_signer_provenance(attestation_meta, trusted_signer_repo, trusted_signer_workflow):
    if not attestation_meta.get("owner") and not attestation_meta.get("repo"):
        raise ValueError("Verification requires --owner (-o) or --repo anchor")
    if attestation_meta.get("signer_repo") != trusted_signer_repo:
        raise ValueError(f"Untrusted signer-repo blocked: {attestation_meta.get('signer_repo')}")
    if trusted_signer_workflow and attestation_meta.get("signer_workflow") != trusted_signer_workflow:
        raise ValueError(f"Untrusted signer-workflow blocked: {attestation_meta.get('signer_workflow')}")
    return True

def enforce_signer_policy(attestation_meta, trusted_repo, trusted_wf, ssm_client=None, sts_client=None):
    verify_account_lock(sts_client)
    verify_signer_provenance(attestation_meta, trusted_repo, trusted_wf)
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    param_name = "/secops/pillar23/code09/trusted-signer"
    try:
        ssm.put_parameter(
            Name=param_name,
            Value=json.dumps({"signer_repo": trusted_repo, "signer_workflow": trusted_wf}),
            Type="String",
            Overwrite=True
        )
        if param_name not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(param_name)
        return {"status": "SIGNER_VERIFIED", "signer_repo": trusted_repo}
    except ClientError as exc:
        raise RuntimeError(f"SSM error: {exc.response['Error']['Code']}")

def cleanup_resources(ssm_client=None):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    for param_name in reversed(list(CREATED_RESOURCES)):
        try:
            ssm.delete_parameter(Name=param_name)
        except ClientError:
            pass
        CREATED_RESOURCES.remove(param_name)
    return True

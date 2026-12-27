"""Fail-closed Docker sandbox + trace & differential verification for agentloop."""
from .docker import DockerSandboxRunner, build_docker_command, doctor, verify_attestation
from .policy import (
    BundleError,
    SandboxAttestationError,
    SandboxError,
    SandboxPolicy,
    SandboxUnavailable,
    bundle_manifest,
    snapshot_tree_digest,
    stage_bundle,
    validate_relative_path,
)
from .receipt import SandboxReceipt, evaluate_reproduction

__all__ = [
    "DockerSandboxRunner", "build_docker_command", "doctor", "verify_attestation",
    "BundleError", "SandboxAttestationError", "SandboxError", "SandboxPolicy",
    "SandboxUnavailable", "bundle_manifest", "snapshot_tree_digest", "stage_bundle",
    "validate_relative_path", "SandboxReceipt", "evaluate_reproduction",
]

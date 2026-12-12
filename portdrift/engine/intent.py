from pathlib import Path
from typing import Optional
import yaml
from pydantic import BaseModel, Field


class AllowedPortRule(BaseModel):
    port: int
    proto: str = "tcp"
    process: Optional[str] = None
    note: Optional[str] = None


class HostPolicyExpectation(BaseModel):
    expected_firewall: Optional[str] = None  # "active" | "inactive"
    default_inbound: Optional[str] = None    # "deny" | "reject" | "allow"


class IntentPolicy(BaseModel):
    version: int = 1
    host_policy: HostPolicyExpectation = Field(default_factory=HostPolicyExpectation)
    allowed_public_ports: list[AllowedPortRule] = Field(default_factory=list)
    internal_only_ports: list[int] = Field(default_factory=list)


def load_intent_policy(path: Optional[str]) -> Optional[IntentPolicy]:
    if not path:
        return None
    policy_path = Path(path)
    if not policy_path.is_file():
        raise FileNotFoundError(f"Intent policy file not found: {path}")
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    return IntentPolicy.model_validate(raw)
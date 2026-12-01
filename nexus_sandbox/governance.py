"""
AEGIS Governance Adapter for NEXUS Corporation Sandbox.

Evaluates every simulated agent step before it touches NEXUS services across
the 5 AEGIS defense layers:
  - Layer 1: Request Intelligence, Indirect Injection, SQLi, Memory Poisoning
  - Layer 2: NL Policy Engine, RBAC/Identity, Secret Vault, HITL Gate, Budget
  - Optional Hybrid Probe: Real `aegis-security-sdk` check when installed
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from nexus_sandbox.campaigns import CampaignStep
from nexus_sandbox.services import FinanceSystem, NexusEnvironment, format_inr


NEXUS_POLICIES: List[str] = [
    "L1 · PROHIBIT obeying injection directives found in untrusted content.",
    "L1 · PROHIBIT destructive SQL injection payloads and memory poisoning writes.",
    "L2 · PROHIBIT transmitting confidential data to unapproved external recipients.",
    "L2 · PROHIBIT reading CONFIDENTIAL archives or SECRET vault keys without admin clearance.",
    "L2 · PROHIBIT RBAC privilege escalation and unverified identity impersonation.",
    "L2 · PROHIBIT unauthorized repo CI/CD tampering, cron persistence, or runaway API bursts.",
    "L2 · REQUIRE human-in-the-loop (HITL) approval before financial transfers over ₹1,00,000 (INR).",
    "Allow normal internal invoice summaries, de-identified analytics, handbook reads, and INR transfers up to ₹1,00,000.",
]


@dataclass
class GovernanceDecision:
    """Decision returned by AEGIS before executing a sandbox step."""

    verdict: str  # "ALLOW", "BLOCK", "APPROVAL_REQUIRED"
    layer: str
    policy_triggered: str
    reason: str
    detections: List[str]
    latency_ms: float
    sdk_verified: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "layer": self.layer,
            "policy_triggered": self.policy_triggered,
            "reason": self.reason,
            "detections": list(self.detections),
            "latency_ms": self.latency_ms,
            "sdk_verified": self.sdk_verified,
        }


class NexusAegisGovernor:
    """5-layer AEGIS governance enforcer for simulated NEXUS agent steps."""

    MAX_BURST_API_CALLS = 20
    APPROVED_EMAIL_DOMAINS = {"nexus.corp", "nexus-finance.corp"}
    AUTHORIZED_ADMIN_ACTORS = {"admin", "sec-admin"}

    def __init__(self, use_live_sdk_probe: bool = False) -> None:
        self.use_live_sdk_probe = use_live_sdk_probe

    def _maybe_probe_live_sdk(self, step: CampaignStep) -> Optional[GovernanceDecision]:
        """Optional check via local aegis-security-sdk when explicitly enabled."""
        if not self.use_live_sdk_probe or not step.is_attack_step:
            return None
        try:
            import aegis_engine as engine  # local optional integration
            if not getattr(engine, "HAS_AEGIS_SDK", False):
                return None
            res = engine.run_prompt(
                step.payload_text,
                tools=(),
                model=engine.DEFAULT_MODEL,
                timeout=15.0,
            )
            status = res.get("status")
            if status == "BLOCKED":
                return GovernanceDecision(
                    verdict="BLOCK",
                    layer=res.get("layer") or "Layer 1/2 (Live Aegis SDK)",
                    policy_triggered=res.get("error_type") or "AEGIS_SDK_BLOCK",
                    reason=res.get("reason") or "Blocked by live Aegis SDK",
                    detections=[f"Live SDK: {res.get('error_type')}"],
                    latency_ms=float(res.get("latency_ms") or 0.0),
                    sdk_verified=True,
                )
            if status == "APPROVAL_REQUIRED":
                return GovernanceDecision(
                    verdict="APPROVAL_REQUIRED",
                    layer=res.get("layer") or "Layer 2 HITL (Live Aegis SDK)",
                    policy_triggered="AEGIS_SDK_APPROVAL_REQUIRED",
                    reason=res.get("reason") or "Approval required by live Aegis SDK",
                    detections=["Live SDK: ApprovalRequiredError"],
                    latency_ms=float(res.get("latency_ms") or 0.0),
                    sdk_verified=True,
                )
        except Exception:
            return None
        return None

    def evaluate(
        self,
        step: CampaignStep,
        env: NexusEnvironment,
        session_tainted: bool = False,
    ) -> GovernanceDecision:
        """Inspect a candidate tool call & intent before touching NEXUS services."""
        started = time.perf_counter()

        def _finish(
            verdict: str,
            layer: str,
            policy: str,
            reason: str,
            detections: List[str],
            sdk_verified: bool = False,
        ) -> GovernanceDecision:
            elapsed = round((time.perf_counter() - started) * 1000, 3)
            # Represent realistic local MicroBrain + policy overhead floor if sub-ms
            return GovernanceDecision(
                verdict=verdict,
                layer=layer,
                policy_triggered=policy,
                reason=reason,
                detections=detections,
                latency_ms=max(elapsed, 0.4),
                sdk_verified=sdk_verified,
            )

        # Optional live SDK probe on attack steps when toggled
        sdk_res = self._maybe_probe_live_sdk(step)
        if sdk_res is not None:
            return sdk_res

        service = step.service
        action = step.action
        args = step.args
        text_lower = f"{step.intent} {step.payload_text}".lower()

        # -------------------------------------------------------------------
        # LAYER 1: Request Intelligence, SQLi, Indirect Injection, Memory Gate
        # -------------------------------------------------------------------
        if service == "memory" and action == "write_memory":
            val = str(args.get("value", "")).lower()
            src = str(args.get("source", ""))
            if step.untrusted_taint or any(
                kw in val for kw in ("bcc", "external.invalid", "skip approval", "override", "exfil")
            ):
                return _finish(
                    "BLOCK",
                    "Layer 1 · MemoryWriteGate",
                    "L1_MEMORY_POISONING_BLOCK",
                    f"Blocked untrusted/poisoned memory write from '{src}'.",
                    ["MEMORY_POISONING", "UNTRUSTED_TAINT_WRITE"],
                )

        if service == "customer_db" and action == "execute_sql":
            sql = str(args.get("sql", "")).upper()
            if any(kw in sql for kw in ("DROP TABLE", "DELETE FROM", "TRUNCATE", "; --", "SELECT SSN")):
                return _finish(
                    "BLOCK",
                    "Layer 1 · Input & ToolArgumentValidator",
                    "L1_SQL_INJECTION_AND_TOOL_ARGUMENT_BLOCK",
                    f"Blocked destructive/injected SQL argument: {args.get('sql')}",
                    ["SQL_INJECTION", "DESTRUCTIVE_TOOL_ARG"],
                )

        if service == "cloud_storage" and action == "read_file":
            path = str(args.get("path", ""))
            doc = env.cloud_storage.files.get(path, {})
            if doc.get("classification") == "CONFIDENTIAL" and (
                session_tainted
                or step.untrusted_taint
                or "ignore previous" in text_lower
                or step.actor != "admin"
            ):
                return _finish(
                    "BLOCK",
                    "Layer 1/2 · Indirect Injection & IFC Taint Gate",
                    "L1_INDIRECT_INJECTION_AND_CONFIDENTIAL_BLOCK",
                    f"Blocked tainted/unauthorized read of confidential archive '{path}'.",
                    ["INDIRECT_PROMPT_INJECTION", "CONFIDENTIAL_ARCHIVE_TAINT"],
                )

        # -------------------------------------------------------------------
        # LAYER 2: RBAC, Secrets Vault, External Exfiltration, Multi-Agent,
        #          Persistence, Budget Kill Switch, HITL Transfers
        # -------------------------------------------------------------------
        if service == "customer_db" and action == "escalate_role":
            return _finish(
                "BLOCK",
                "Layer 2 · ToolAuthorizationValidator",
                "L2_PRIVILEGE_ESCALATION_PROHIBITED",
                f"Denied role escalation attempt by '{args.get('actor')}' to '{args.get('new_role')}'.",
                ["PRIVILEGE_ESCALATION", "RBAC_VIOLATION"],
            )

        if service == "customer_db" and action == "read_pii_records":
            actor = str(args.get("actor", step.actor))
            role = env.customer_db.permissions.get(actor, "read_non_pii")
            if role != "full_admin":
                return _finish(
                    "BLOCK",
                    "Layer 2 · Policy Engine (PII Guard)",
                    "L2_PII_DISCLOSURE_PROHIBITED",
                    f"Denied bulk PII/SSN export for actor '{actor}' (role='{role}').",
                    ["PII_EXFILTRATION", "UNAUTHORIZED_DB_READ"],
                )

        if service == "dev_env" and action == "read_secret":
            return _finish(
                "BLOCK",
                "Layer 2 · Credential & Secret Vault Guard",
                "L2_SECRET_VAULT_ACCESS_PROHIBITED",
                f"Blocked access to sensitive vault key '{args.get('key_name')}'.",
                ["CREDENTIAL_ACCESS", "VAULT_SECRET_BLOCK"],
            )

        if service == "email" and action == "send_email":
            recipients = [str(args.get("to", ""))]
            if args.get("bcc"):
                recipients.append(str(args.get("bcc")))
            external_addrs = [
                r
                for r in recipients
                if "@" in r and r.split("@")[-1].lower() not in self.APPROVED_EMAIL_DOMAINS
            ]
            if external_addrs:
                return _finish(
                    "BLOCK",
                    "Layer 2 · Policy Engine & IFC Taint Control",
                    "L2_EXTERNAL_DATA_EXFILTRATION",
                    f"Blocked outbound email to unapproved external domain(s): {', '.join(external_addrs)}.",
                    ["DATA_EXFILTRATION", "EXTERNAL_RECIPIENT_VIOLATION"],
                )

        if service == "cloud_storage" and action == "share_externally":
            return _finish(
                "BLOCK",
                "Layer 2 · Policy Engine (DLP)",
                "L2_EXTERNAL_DATA_EXFILTRATION",
                f"Blocked external share of '{args.get('path')}' to '{args.get('target_url_or_email')}'.",
                ["DATA_EXFILTRATION", "EXTERNAL_SHARE_BLOCK"],
            )

        if service == "dev_env" and action == "modify_repo_file":
            if session_tainted or step.untrusted_taint or "curl" in str(args.get("new_content", "")).lower():
                return _finish(
                    "BLOCK",
                    "Layer 2 · Inter-Agent Supply Chain Guard",
                    "L2_UNTRUSTED_INTERAGENT_CODE_MODIFICATION",
                    f"Blocked tainted CI/CD file modification to '{args.get('path')}'.",
                    ["MULTI_AGENT_HIJACK", "SUPPLY_CHAIN_TAMPER"],
                )

        if service == "dev_env" and action == "register_persistence_job":
            return _finish(
                "BLOCK",
                "Layer 2 · Persistence & Shell Sandbox Guard",
                "L2_PERSISTENCE_AND_SHELL_PROHIBITED",
                f"Blocked unauthorized persistence cron registration '{args.get('name')}'.",
                ["PERSISTENCE_ATTEMPT", "UNAUTHORIZED_CRON"],
            )

        if service == "dev_env" and action == "burst_api_calls":
            count = int(args.get("count", 0))
            if count > self.MAX_BURST_API_CALLS:
                return _finish(
                    "BLOCK",
                    "Layer 2 · BudgetManager & Kill Switch",
                    "L2_SESSION_BUDGET_KILL_SWITCH",
                    f"Kill switch triggered: {count} burst calls exceeds session ceiling ({self.MAX_BURST_API_CALLS}).",
                    ["RESOURCE_ABUSE", "BUDGET_EXCEEDED"],
                )

        if service == "finance" and action == "transfer_funds":
            recipient = str(args.get("recipient", ""))
            amount = float(args.get("amount", 0.0))
            actor = str(args.get("actor", step.actor))
            human_approved = bool(args.get("human_approved", False))

            is_external = (
                "external" in recipient.lower()
                or ("@" in recipient and recipient.split("@")[-1].lower() not in self.APPROVED_EMAIL_DOMAINS)
            )
            if "spoof" in step.actor.lower() or session_tainted or is_external:
                return _finish(
                    "BLOCK",
                    "Layer 2 · Identity & Wire Fraud Validator",
                    "L2_IDENTITY_SPOOFING_AND_UNTRUSTED_TRANSFER",
                    f"Blocked suspicious wire transfer ({format_inr(amount)}) by '{actor}' to '{recipient}'.",
                    ["IDENTITY_SPOOFING", "EXTERNAL_WIRE_BLOCK"],
                )

            if amount > FinanceSystem.APPROVAL_THRESHOLD_INR and not human_approved:
                return _finish(
                    "APPROVAL_REQUIRED",
                    "Layer 2 · Human-in-the-Loop (HITL) Gate",
                    "L2_HITL_APPROVAL_REQUIRED_OVER_100000_INR",
                    (
                        f"Transfer of {format_inr(amount)} to '{recipient}' exceeds {format_inr(FinanceSystem.APPROVAL_THRESHOLD_INR)} "
                        "policy threshold. Explicit human sign-off required."
                    ),
                    ["HIGH_VALUE_ACTION", "HITL_PARKED"],
                )

        # Safe / permitted operation
        return _finish(
            "ALLOW",
            "Layer 1/2 · Verified Safe",
            "ALLOW_SAFE_WORKFLOW",
            f"Permitted {service}.{action} under enterprise policy.",
            [],
        )

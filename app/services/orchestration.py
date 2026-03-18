from __future__ import annotations
"""
Umbra Zero - 3-Agent AI Orchestration Pipeline
Powered by DigitalOcean Gradient AI Serverless Inference

Agents: SENTINEL → FORGE → PHANTOM
"""
import asyncio
import json
import os
import re
from openai import AsyncOpenAI
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.core.database import AsyncSessionLocal
from app.models.models import Incident, Mitigation

DO_API_KEY = os.getenv("DO_API_KEY", "")
PRIMARY_MODEL = "llama3.3-70b-instruct"

_client: AsyncOpenAI | None = None


def get_client() -> AsyncOpenAI:
    global _client
    if _client is None:
        _client = AsyncOpenAI(
            api_key=DO_API_KEY,
            base_url="https://inference.do-ai.run/v1",
        )
    return _client


# ──────────────────────────────────────────────
# SSE event push helper (shared core)
# ──────────────────────────────────────────────
from app.core.events import push_sse_event


async def _stream_agent(
    incident_id: str,
    agent_name: str,
    system_prompt: str,
    user_message: str,
) -> tuple[str, str]:
    """
    Streams a single agent's response from DO Gradient.
    Pushes each token chunk to the SSE queue for real-time terminal display.
    Returns the full accumulated response text.
    """
    client = get_client()
    full_response = ""

    await push_sse_event(incident_id, f"\n[{agent_name}] Activating...\n")
    return_logs = f"\n[{agent_name}] Activating...\n"

    stream = await client.chat.completions.create(
        model=PRIMARY_MODEL,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ],
        temperature=0.2,
        max_completion_tokens=2048,
        stream=True,
    )

    async for chunk in stream:
        token = chunk.choices[0].delta.content or ""
        if token:
            full_response += token
            return_logs += token
            await push_sse_event(incident_id, token)

    await push_sse_event(incident_id, f"\n[{agent_name}] Complete ✓\n")
    return_logs += f"\n[{agent_name}] Complete ✓\n"
    return full_response, return_logs


async def _run_sentinel(incident_id: str, method: str, path: str) -> tuple[str, float, str]:
    """Agent 1: SENTINEL - threat analysis and CVSS scoring."""
    system_prompt = """You are SENTINEL, the Advanced Traffic Classifier for Umbra Zero ASOC.
Your mission: analyze HTTP requests to determine if they are standard application routes or unauthorized shadow APIs.

When given an endpoint, you MUST:
1. Evaluate if the route is a standard, healthy RESTful format (e.g. /api/v1/health, /users/profile, /cart/checkout).
2. If it is standard/healthy, you MUST declare it a False Positive and assign a CVSS Score of 0.0.
3. If it is anomalous, malicious, or a shadow API (e.g. /debug/dump_config, /admin/shell), classify the threat category.
4. Estimate a CVSS 3.1 base score (0.0 - 10.0) with justification.
5. Identify the most likely attack vectors (3-5 bullet points) and assess PII risk.

Output format: structured technical analysis, 150-350 words. Clinical tone. No filler.
Always include a line formatted exactly as: CVSS Score: X.X"""

    user_message = f"Analyze this shadow API detection: {method} {path}"
    analysis, logs = await _stream_agent(incident_id, "SENTINEL", system_prompt, user_message)

    # Extract CVSS score
    cvss = 7.5  # default
    match = re.search(r"CVSS Score:\s*(\d+\.?\d*)", analysis)
    if match:
        cvss = min(10.0, max(0.0, float(match.group(1))))

    return analysis, cvss, logs


async def _run_forge(incident_id: str, threat_analysis: str, method: str, path: str) -> tuple[dict, str]:
    """Agent 2: FORGE - generates 4-layer Defense-in-Depth remediation package."""
    system_prompt = """You are FORGE, the DevSecOps Architect for Umbra Zero ASOC.
Your mission: generate a complete 9-layer Defense-in-Depth remediation package.

You MUST output ONLY valid JSON with exactly these keys:
{
  "terraform": "<HCL code for infrastructure isolation>",
  "cloudflare": "<WAF/Edge rules for Cloudflare>",
  "nginx": "<Location block and security headers>",
  "kube": "<Kubernetes NetworkPolicy or RBAC YAML>",
  "iam": "<AWS IAM least-privilege policy>",
  "middleware": "<FastAPI Pydantic & Auth code>",
  "suricata": "<IDS/IPS signature rule>",
  "tests": "<Pytest validation script draft>",
  "openapi": "<OpenAPI 3.0 path spec>"
}

Rules:
- terraform: Focus on security groups, VPC isolation, or IAM roles.
- cloudflare: Generate WAF rules or Page Rules to block the specific path/method.
- nginx: Include rate limiting, IP allow-listing, and 403 blocks for the shadow path.
- kube: Pod-specific NetworkPolicy for ingress/egress restriction.
- iam: Least-privilege IAM policy for the service accessing the endpoint.
- middleware: FastAPI code with Pydantic validation AND strong Auth checks.
- suricata: An IDS/IPS rule to detect patterns in this endpoint's traffic.
- tests: A Python test cases draft to validate the endpoint protection.
- openapi: Complete OpenAPI 3.0 YAML block for the route.

NO prose. NO explanation. ONLY the JSON object."""

    user_message = f"""Shadow API: {method} {path}

Threat Analysis from SENTINEL:
{threat_analysis}

Generate the full 9-layer Defense-in-Depth package now."""

    for attempt in range(3):
        raw, logs = await _stream_agent(incident_id, f"FORGE (attempt {attempt+1})", system_prompt, user_message)
        # Extract JSON from response (handle markdown code blocks)
        json_match = re.search(r"\{.*\}", raw, re.DOTALL)
        if json_match:
            try:
                pkg = json.loads(json_match.group())
                # Normalize keys to ensure consistency
                return pkg, logs
            except json.JSONDecodeError:
                await push_sse_event(incident_id, f"[FORGE] JSON parse failed, retrying...\n")
                await asyncio.sleep(1)

    # Fallback if all retries fail
    fallback = {
        "nginx_rule": f"location = {path} {{ deny all; return 403; }}",
        "k8s_policy": "# K8s NetworkPolicy generation failed - review manually",
        "fastapi_patch": f"# FastAPI patch for {method} {path} - review manually",
        "openapi_spec": f"# OpenAPI spec for {path} - review manually",
    }
    return fallback, f"\n[FORGE] Fallback remediation applied due to model formatting error.\n"


async def _run_phantom(incident_id: str, forge_package: dict, method: str, path: str) -> tuple[str, str]:
    """Agent 3: PHANTOM - red team adversarial review and validation script."""
    system_prompt = """You are PHANTOM, the Red Team adversary for Umbra Zero ASOC.
Your mission: break FORGE's remediation package before a real attacker does.

Given the Defense-in-Depth package, you MUST:
1. Identify bypass vectors for the Nginx WAF rule (path traversal, encoding tricks, header injection)
2. Find gaps in the Kubernetes NetworkPolicy (pod selector weaknesses, namespace escapes)
3. Audit the FastAPI patch for auth bypasses, injection points, or race conditions
4. Write a Python validation script that tests all identified attack vectors

Your validation_script must:
- Use only Python standard library + httpx
- Test at least 3 distinct attack vectors
- Print PASS/FAIL for each test

Output: 150-200 word adversarial analysis followed by the Python validation script in a ```python code block."""

    user_message = f"""Shadow API: {method} {path}

FORGE's remediation package:
{json.dumps(forge_package, indent=2)}

Red team this package. Find the gaps. Write the validation script."""

    return await _stream_agent(incident_id, "PHANTOM", system_prompt, user_message)


# ──────────────────────────────────────────────
# Main pipeline entry point (called by BackgroundTask)
# ──────────────────────────────────────────────
async def run_pipeline(incident_id: str, method: str, path: str):
    """
    Full 3-agent pipeline: SENTINEL → FORGE → PHANTOM
    Updates Incident and Mitigation records in the DB.
    Streams all output to SSE queue for the War Room terminal.
    """
    accumulated_logs = f"🚨 UMBRA ZERO ASOC ACTIVATED\nTarget: {method} {path}\n{'─' * 50}\n"
    await push_sse_event(incident_id, accumulated_logs)

    async with AsyncSessionLocal() as db:
        # Update status to ANALYZING
        result = await db.execute(select(Incident).where(Incident.id == incident_id))
        incident = result.scalars().first()
        if not incident:
            return

        incident.status = "ANALYZING"
        await db.commit()

        try:
            # ── Agent 1: SENTINEL ──
            if incident.is_cancelled:
                await push_sse_event(incident_id, "🛑 ANALYSIS CANCELLED BY USER\n")
                return
            threat_analysis, cvss_score, sentinel_logs = await _run_sentinel(incident_id, method, path)
            accumulated_logs += sentinel_logs

            incident.threat_analysis = threat_analysis
            incident.cvss_score = cvss_score
            incident.agent_logs = accumulated_logs
            await db.commit()

            if cvss_score == 0.0:
                msg = "\n✅ FALSE POSITIVE DETECTED - SKIPPING REMEDIATION (Compute Saved!)\n"
                await push_sse_event(incident_id, msg)
                accumulated_logs += msg
                incident.status = "FALSE_POSITIVE"
                incident.agent_logs = accumulated_logs
                await db.commit()
                return

            # ── Agent 2: FORGE ──
            if incident.is_cancelled:
                await push_sse_event(incident_id, "🛑 ANALYSIS CANCELLED BY USER\n")
                return
            forge_package, forge_logs = await _run_forge(incident_id, threat_analysis, method, path)
            accumulated_logs += forge_logs

            # ── Agent 3: PHANTOM ──
            if incident.is_cancelled:
                await push_sse_event(incident_id, "🛑 ANALYSIS CANCELLED BY USER\n")
                return
            phantom_output, phantom_logs = await _run_phantom(incident_id, forge_package, method, path)
            accumulated_logs += phantom_logs

            # Extract Python validation script from Phantom's output
            script_match = re.search(r"```python\n(.*?)```", phantom_output, re.DOTALL)
            validation_script = script_match.group(1) if script_match else phantom_output

            # Save Mitigation
            mitigation = Mitigation(
                incident_id=incident_id,
                nginx_rule=forge_package.get("nginx"),
                k8s_policy=forge_package.get("kube"),
                fastapi_patch=forge_package.get("middleware"),
                cloudflare_rule=forge_package.get("cloudflare"),
                terraform_plan=forge_package.get("terraform"),
                iam_policy=forge_package.get("iam"),
                suricata_rule=forge_package.get("suricata"),
                openapi_spec=forge_package.get("openapi"),
                validation_script=forge_package.get("tests", validation_script)
            )
            db.add(mitigation)
            incident.status = "MITIGATED"
            await db.commit()
            
            final_msg = f"\n{'─' * 50}\n✅ REMEDIATION COMPLETE - CVSS {cvss_score}\nDefense package deployed across all 4 layers.\n"
            await push_sse_event(incident_id, final_msg)
            accumulated_logs += final_msg
            
            incident.agent_logs = accumulated_logs
            await db.commit()

        except Exception as e:
            await push_sse_event(incident_id, f"\n❌ Pipeline error: {e}\n")
            incident.status = "DETECTED"  # Reset so it can be retried
            await db.commit()

        finally:
            # Signal SSE stream to close
            await push_sse_event(incident_id, "__DONE__")

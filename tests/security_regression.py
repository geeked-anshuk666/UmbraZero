"""
Security Regression Suite - Pentagon Level Requirement.
Tests:
1. Security Headers (CSP, HSTS, etc.)
2. Rate Limiting (SlowAPI)
3. Input Sanitization (Pydantic regex)
"""
import httpx
import asyncio
import time

BASE_URL = "http://127.0.0.1:8000"

async def test_headers():
    print("[RUNNING] Test Headers...")
    async with httpx.AsyncClient() as client:
        response = await client.get(f"{BASE_URL}/")
        headers = response.headers
        
        checks = {
            "Content-Security-Policy": "default-src",
            "Strict-Transport-Security": "max-age",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff"
        }
        
        for h, expected in checks.items():
            if h in headers and expected in headers[h]:
                print(f"  [PASS] {h}")
            else:
                print(f"  [FAIL] {h} (Found: {headers.get(h)})")

async def test_rate_limiting():
    print("[RUNNING] Test Rate Limiting...")
    async with httpx.AsyncClient() as client:
        # We hit the /demo endpoint (limit: 5/min)
        for i in range(7):
            response = await client.post(f"{BASE_URL}/demo")
            if response.status_code == 429:
                print(f"  [PASS] Rate limited on request {i+1}")
                return
            await asyncio.sleep(0.1)
        print("  [FAIL] Rate limit not triggered after 7 attempts")

async def test_input_sanitization():
    print("[RUNNING] Test Input Sanitization...")
    async with httpx.AsyncClient() as client:
        # Attempt malicious path (regex: ^[a-zA-Z0-9/_.-]+$)
        payload = {
            "logs": [{"method": "GET", "path": "/path;--' OR 1=1"}]
        }
        response = await client.post(f"{BASE_URL}/ingest", json=payload)
        if response.status_code == 422:
            print("  [PASS] Malicious path rejected (422)")
        else:
            print(f"  [FAIL] Malicious path accepted with status {response.status_code}")

async def main():
    try:
        await test_headers()
        await test_input_sanitization()
        # Rate limit test might take time or fail if we already hit it, so run last
        await test_rate_limiting()
    except Exception as e:
        print(f"[ERROR] Suite failed: {e}")

if __name__ == "__main__":
    asyncio.run(main())

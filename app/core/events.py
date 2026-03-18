"""
Shared in-memory SSE event queues.
Extracted to avoid circular imports between dashboard.py and orchestration.py.
"""
import asyncio

# {incident_id: asyncio.Queue[str]}
_sse_queues: dict[str, asyncio.Queue] = {}


def get_or_create_queue(incident_id: str) -> asyncio.Queue:
    if incident_id not in _sse_queues:
        _sse_queues[incident_id] = asyncio.Queue()
    return _sse_queues[incident_id]


async def push_sse_event(incident_id: str, data: str):
    """Push a log token to the SSE queue for the given incident."""
    queue = get_or_create_queue(incident_id)
    await queue.put(data)


async def wait_for_event(incident_id: str, timeout: float = 30.0) -> str | None:
    """Wait for an event from the queue with a timeout."""
    queue = get_or_create_queue(incident_id)
    try:
        return await asyncio.wait_for(queue.get(), timeout=timeout)
    except asyncio.TimeoutError:
        return None

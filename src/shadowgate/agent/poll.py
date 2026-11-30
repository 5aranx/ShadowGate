from __future__ import annotations

import time

import httpx

from shadowgate.agent.executor import Executor


class AgentAuthError(Exception):
    """The server rejected the agent credential."""


class Poller:
    def __init__(
        self, executor: Executor, server_url: str, *, agent_token: str,
        poll_interval: float = 1.0, result_retries: int = 3, retry_backoff: float = 1.0,
    ) -> None:
        self.executor = executor
        self.server_url = server_url.rstrip("/")
        self.agent_token = agent_token
        self.poll_interval = poll_interval
        self.result_retries = result_retries
        self.retry_backoff = retry_backoff
        self._pending: dict[str, object] | None = None

    def make_client(self, transport: httpx.BaseTransport | None = None) -> httpx.Client:
        return httpx.Client(headers={"X-ShadowGate-Agent-Token": self.agent_token},
                            transport=transport)

    def _deliver(self, client: httpx.Client) -> None:
        for attempt in range(self.result_retries + 1):
            if attempt:
                time.sleep(self.retry_backoff)
            try:
                response = client.post(f"{self.server_url}/agent/result", json=self._pending)
            except httpx.TransportError:
                continue
            if response.status_code in (401, 403):
                raise AgentAuthError("invalid agent credential")
            if response.is_success or response.is_client_error:
                self._pending = None
                return

    def poll_once(self, client: httpx.Client) -> bool:
        if self._pending is not None:
            self._deliver(client)
            if self._pending is not None:
                return False
        response = client.post(f"{self.server_url}/agent/poll", json={})
        if response.status_code in (401, 403):
            raise AgentAuthError("invalid agent credential")
        if response.status_code != 200:
            return False
        try:
            payload = response.json()
        except ValueError:
            return False
        if not isinstance(payload, dict):
            return False
        job = payload.get("job")
        if (
            not isinstance(job, dict)
            or not isinstance(job.get("id"), str)
            or not isinstance(job.get("action"), str)
        ):
            return False
        result = self.executor.run(job["id"], job["action"], job.get("params", {}))
        self._pending = {"job_id": job["id"], "ok": result.ok, "data": result.data,
                         "error": result.error}
        self._deliver(client)
        return True

    def run(self) -> None:
        with self.make_client() as client:
            while True:
                try:
                    if not self.poll_once(client):
                        time.sleep(self.poll_interval)
                except (httpx.HTTPError, ValueError):
                    time.sleep(self.poll_interval)

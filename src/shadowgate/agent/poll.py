from __future__ import annotations

import ssl
import time

import httpx

from shadowgate.agent.executor import Executor


class AgentAuthError(Exception):
    """The server kept rejecting the agent credential."""


class AgentTLSError(Exception):
    """The server's TLS certificate failed verification; retrying will not help."""


class Poller:
    def __init__(
        self, executor: Executor, server_url: str, *, agent_token: str,
        poll_interval: float = 1.0, result_retries: int = 3, retry_backoff: float = 1.0,
        auth_retries: int = 3, verify: ssl.SSLContext | bool = True,
    ) -> None:
        self.executor = executor
        self.server_url = server_url.rstrip("/")
        self.agent_token = agent_token
        self.poll_interval = poll_interval
        self.result_retries = result_retries
        self.retry_backoff = retry_backoff
        self.auth_retries = auth_retries
        self.verify = verify
        self._auth_failures = 0
        self._pending: dict[str, object] | None = None

    def make_client(self, transport: httpx.BaseTransport | None = None) -> httpx.Client:
        return httpx.Client(headers={"X-ShadowGate-Agent-Token": self.agent_token},
                            transport=transport, verify=self.verify)

    def _check_auth(self, response: httpx.Response) -> bool:
        """Return False for a rejected credential, raising once rejections persist.

        A single 401 can be transient (a server restart, or a server-side fault), so
        only ``auth_retries`` consecutive rejections stop the agent. 403 is final.
        """
        if response.status_code == 403:
            raise AgentAuthError("agent credential forbidden")
        if response.status_code != 401:
            self._auth_failures = 0
            return True
        self._auth_failures += 1
        if self._auth_failures > self.auth_retries:
            raise AgentAuthError("invalid agent credential")
        time.sleep(self.retry_backoff * self._auth_failures)
        return False

    def _deliver(self, client: httpx.Client) -> None:
        for attempt in range(self.result_retries + 1):
            if attempt:
                time.sleep(self.retry_backoff)
            try:
                response = client.post(f"{self.server_url}/agent/result", json=self._pending)
            except httpx.TransportError:
                continue
            if not self._check_auth(response):
                continue
            if response.is_success or response.is_client_error:
                self._pending = None
                return

    def poll_once(self, client: httpx.Client) -> bool:
        if self._pending is not None:
            self._deliver(client)
            if self._pending is not None:
                return False
        response = client.post(f"{self.server_url}/agent/poll", json={})
        if not self._check_auth(response) or response.status_code != 200:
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
                except httpx.ConnectError as exc:
                    if _is_certificate_failure(exc):
                        raise AgentTLSError(str(exc)) from exc
                    time.sleep(self.poll_interval)
                except (httpx.HTTPError, ValueError):
                    time.sleep(self.poll_interval)


def _is_certificate_failure(exc: BaseException) -> bool:
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, ssl.SSLCertVerificationError):
            return True
        seen = seen.__cause__ or seen.__context__
    return "CERTIFICATE_VERIFY_FAILED" in str(exc)

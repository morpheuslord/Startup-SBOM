"""Enterprise LLM routes (Bedrock, Azure OpenAI, Vertex AI) over mocked transports.

Each test builds the model exactly as a scan would (``build_model`` with the
:class:`ProviderFactory`), runs one agent turn and inspects the HTTP request that would
have left the machine: endpoint, region and the credential the SDK chain picked.
"""

from __future__ import annotations

import json
import sys
import types
from collections.abc import Iterator
from typing import Any

import httpx2
import pydantic_ai.models as pai_models
import pytest
from pydantic_ai import Agent

from startup_sbom.ai import AIConfigError, AIUnavailableError
from startup_sbom.ai.providers import (
    ALIASES,
    PROVIDERS,
    ProviderFactory,
    available_providers,
    build_model,
    detect_provider,
    price_for,
    resolve,
)

ENTERPRISE = ("bedrock", "azure", "google-cloud")


@pytest.fixture
def allow_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests replace the transport, so letting the agent 'send' is safe."""
    monkeypatch.setattr(pai_models, "ALLOW_MODEL_REQUESTS", True)


def _ask(model: Any) -> str:
    return str(Agent(model).run_sync("say hello").output)


# --------------------------------------------------------------------------- AWS Bedrock
class _Raw:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def stream(self, **_: Any) -> Iterator[bytes]:
        yield self.body


CONVERSE_OK = {
    "output": {"message": {"role": "assistant", "content": [{"text": "hello from bedrock"}]}},
    "stopReason": "end_turn",
    "usage": {"inputTokens": 5, "outputTokens": 3, "totalTokens": 8},
    "metrics": {"latencyMs": 1},
}


def _stub_bedrock(model: Any, status: int = 200, body: Any = None) -> list[Any]:
    """Answer Converse calls locally after botocore signed them; returns the requests."""
    from botocore.awsrequest import AWSResponse

    sent: list[Any] = []

    def before_send(request: Any, **_: Any) -> AWSResponse:
        sent.append(request)
        payload = json.dumps(CONVERSE_OK if body is None else body).encode()
        headers = {"content-type": "application/json"}
        if status != 200:
            headers["x-amzn-errortype"] = "AccessDeniedException"
        return AWSResponse(request.url, status, headers, _Raw(payload))

    model.client.meta.events.register("before-send.bedrock-runtime.Converse", before_send)
    return sent


def _header(request: Any, name: str) -> str:
    value = request.headers.get(name)
    return value.decode() if isinstance(value, bytes) else str(value)


@pytest.mark.usefixtures("allow_requests")
def test_bedrock_signs_with_the_default_credential_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "example-secret")
    model = build_model("bedrock:eu.anthropic.claude-haiku-4-5-20251001-v1:0")
    sent = _stub_bedrock(model)
    assert _ask(model) == "hello from bedrock"
    (request,) = sent
    assert request.url == (
        "https://bedrock-runtime.eu-west-1.amazonaws.com/model/"
        "eu.anthropic.claude-haiku-4-5-20251001-v1%3A0/converse"
    )
    auth = _header(request, "Authorization")
    assert auth.startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
    assert "/eu-west-1/bedrock/aws4_request" in auth
    assert "example-secret" not in auth
    sent_body = json.loads(request.body)
    assert sent_body["messages"][0]["content"][0]["text"] == "say hello"


@pytest.mark.usefixtures("allow_requests")
def test_bedrock_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "bedrock-api-key")
    model = build_model(PROVIDERS["bedrock"].profiles["cheap"])
    sent = _stub_bedrock(model)
    assert _ask(model) == "hello from bedrock"
    assert _header(sent[0], "Authorization") == "Bearer bedrock-api-key"
    assert sent[0].url.startswith("https://bedrock-runtime.us-east-1.amazonaws.com/")


@pytest.mark.usefixtures("allow_requests")
def test_bedrock_access_denied_surfaces(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    model = build_model(PROVIDERS["bedrock"].profiles["cheap"])
    _stub_bedrock(model, status=403, body={"message": "not allowed"})
    with pytest.raises(Exception, match=r"AccessDenied|not allowed|403"):
        _ask(model)


def test_bedrock_without_region() -> None:
    pytest.importorskip("boto3")
    with pytest.raises(AIConfigError, match="AWS_REGION"):
        build_model(PROVIDERS["bedrock"].profiles["cheap"])


def test_bedrock_without_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(AIUnavailableError, match="ai-bedrock"):
        ProviderFactory({"AWS_REGION": "us-east-1"}).bedrock()


# --------------------------------------------------------------------------- Azure OpenAI
def _chat_ok(text: str = "hello from azure") -> dict[str, Any]:
    return {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1,
        "model": "gpt-6-luna",
        "choices": [
            {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}
        ],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
    }


class _Recorder:
    def __init__(self, status: int = 200, body: Any = None) -> None:
        self.requests: list[Any] = []
        self.status = status
        self.body = body

    def azure(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return httpx2.Response(self.status, json=self.body if self.body is not None else _chat_ok())


AZURE_ENV = {"AZURE_OPENAI_ENDPOINT": "https://contoso-ai.openai.azure.com"}


@pytest.mark.usefixtures("allow_requests")
def test_azure_with_resource_key() -> None:
    rec = _Recorder()
    factory = ProviderFactory(
        {**AZURE_ENV, "AZURE_OPENAI_API_KEY": "resource-key"},
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(rec.azure)),
    )
    assert _ask(build_model("azure:sec-review-deploy", factory=factory)) == "hello from azure"
    (request,) = rec.requests
    assert str(request.url) == (
        "https://contoso-ai.openai.azure.com/openai/deployments/sec-review-deploy/"
        "chat/completions?api-version=2024-10-21"
    )
    assert request.headers["api-key"] == "resource-key"
    assert "authorization" not in request.headers


@pytest.mark.usefixtures("allow_requests")
def test_azure_with_entra_id(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[Any, ...]] = []

    class FakeCredential:
        def __init__(self) -> None:
            calls.append(("credential",))

    def get_bearer_token_provider(credential: Any, scope: str) -> Any:
        calls.append(("provider", type(credential).__name__, scope))
        return lambda: "entra-token"

    fake = types.ModuleType("azure.identity")
    fake.DefaultAzureCredential = FakeCredential  # type: ignore[attr-defined]
    fake.get_bearer_token_provider = get_bearer_token_provider  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "azure.identity", fake)
    rec = _Recorder()
    factory = ProviderFactory(
        {**AZURE_ENV, "OPENAI_API_VERSION": "2025-04-01-preview"},
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(rec.azure)),
    )
    assert _ask(build_model("azure:gpt-6-luna", factory=factory)) == "hello from azure"
    (request,) = rec.requests
    assert request.headers["authorization"] == "Bearer entra-token"
    assert "api-key" not in request.headers
    assert "api-version=2025-04-01-preview" in str(request.url)
    assert calls == [
        ("credential",),
        ("provider", "FakeCredential", "https://cognitiveservices.azure.com/.default"),
    ]


def test_azure_entra_without_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "azure.identity", None)
    with pytest.raises(AIUnavailableError, match="ai-azure"):
        ProviderFactory(AZURE_ENV).azure()


def test_azure_without_endpoint() -> None:
    with pytest.raises(AIConfigError, match="AZURE_OPENAI_ENDPOINT"):
        build_model("azure:x", factory=ProviderFactory({"AZURE_OPENAI_API_KEY": "k"}))


@pytest.mark.usefixtures("allow_requests")
def test_azure_error_response_surfaces() -> None:
    rec = _Recorder(status=401, body={"error": {"code": "401", "message": "bad key"}})
    factory = ProviderFactory(
        {**AZURE_ENV, "AZURE_OPENAI_API_KEY": "wrong"},
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(rec.azure)),
    )
    with pytest.raises(Exception, match=r"401|bad key"):
        _ask(build_model("azure:d", factory=factory))


# --------------------------------------------------------------------------- Vertex AI
GENERATE_OK = {
    "candidates": [
        {
            "content": {"role": "model", "parts": [{"text": "hello from vertex"}]},
            "finishReason": "STOP",
        }
    ],
    "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 2, "totalTokenCount": 5},
    "modelVersion": "gemini-3.1-flash-lite",
}


@pytest.fixture
def adc(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Application Default Credentials replaced by a fixed access token."""
    import google.auth
    from google.oauth2.credentials import Credentials

    asked: list[Any] = []

    def default(*args: Any, **kwargs: Any) -> tuple[Credentials, str]:
        asked.append(kwargs)
        return Credentials(token="ya29.adc-token"), "adc-project"  # noqa: S106 - fake

    monkeypatch.setattr(google.auth, "default", default)
    return asked


@pytest.mark.usefixtures("allow_requests")
def test_vertex_uses_adc_never_an_api_key(adc: list[Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GOOGLE_API_KEY", "gemini-api-key-must-not-be-used")
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(200, json=GENERATE_OK)

    factory = ProviderFactory(
        {"GOOGLE_CLOUD_PROJECT": "corp-sec", "GOOGLE_CLOUD_LOCATION": "europe-west4"},
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(handler)),
    )
    model = build_model(PROVIDERS["google-cloud"].profiles["cheap"], factory=factory)
    assert _ask(model) == "hello from vertex"
    (request,) = seen
    assert str(request.url).startswith(
        "https://europe-west4-aiplatform.googleapis.com/v1beta1/projects/corp-sec/"
        "locations/europe-west4/publishers/google/models/gemini-3.1-flash-lite:generateContent"
    )
    assert request.headers["authorization"] == "Bearer ya29.adc-token"
    assert "x-goog-api-key" not in request.headers
    assert "gemini-api-key" not in str(request.url)
    assert adc  # ADC was consulted


@pytest.mark.usefixtures("allow_requests")
def test_vertex_default_location(adc: list[Any]) -> None:
    seen: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(str(request.url))
        return httpx2.Response(200, json=GENERATE_OK)

    factory = ProviderFactory(
        {"GOOGLE_CLOUD_PROJECT": "corp-sec"},
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(handler)),
    )
    _ask(build_model("google-cloud:gemini-3.8-flash", factory=factory))
    assert seen[0].startswith("https://us-central1-aiplatform.googleapis.com/")


@pytest.mark.usefixtures("allow_requests")
def test_vertex_permission_denied_surfaces(adc: list[Any]) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            403, json={"error": {"code": 403, "message": "denied", "status": "PERMISSION_DENIED"}}
        )

    factory = ProviderFactory(
        {"GOOGLE_CLOUD_PROJECT": "p"},
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(handler)),
    )
    with pytest.raises(Exception, match=r"403|denied|PERMISSION"):
        _ask(build_model("google-cloud:gemini-3.8-flash", factory=factory))


# --------------------------------------------------------------------------- resolution
def test_enterprise_routes_are_never_auto_detected() -> None:
    env = {
        "AWS_PROFILE": "corp",
        "AZURE_OPENAI_ENDPOINT": "https://x.openai.azure.com",
        "GOOGLE_CLOUD_PROJECT": "p",
    }
    configured = available_providers(env)
    assert all(configured[n] for n in ENTERPRISE)  # shown as configured ...
    assert detect_provider(env) is None  # ... but never picked on their own
    with pytest.raises(AIConfigError, match="no AI provider configured") as exc:
        resolve(env=env)
    assert "AWS_PROFILE" not in str(exc.value)


def test_enterprise_route_has_no_fallbacks_and_is_no_fallback() -> None:
    env = {"ANTHROPIC_API_KEY": "a", "OPENAI_API_KEY": "o", "AWS_PROFILE": "corp"}
    choice = resolve(provider="bedrock", env=env)
    assert choice.provider == "bedrock"
    assert choice.fallbacks == ()
    assert choice.orchestrator == PROVIDERS["bedrock"].profiles["cheap"]
    public = resolve(env=env)
    assert public.provider == "anthropic"
    assert all(not m.startswith(ENTERPRISE) for m in public.fallbacks)


@pytest.mark.parametrize(("alias", "name"), sorted(ALIASES.items()))
def test_aliases(alias: str, name: str) -> None:
    assert resolve(provider=alias, env={}).provider == name


@pytest.mark.parametrize("name", ENTERPRISE)
def test_enterprise_profiles_and_docs(name: str) -> None:
    info = PROVIDERS[name]
    assert info.auto is False
    assert info.auth
    assert info.env
    for tier in ("cheap", "balanced", "quality"):
        assert info.profiles[tier].startswith(f"{name}:")
    cheap = price_for(info.profiles["cheap"])
    assert cheap is not None
    assert cheap.verified is False


def test_explicit_model_on_enterprise_route() -> None:
    choice = resolve(model="bedrock:eu.anthropic.claude-sonnet-5", env={})
    assert (choice.provider, choice.explicit, choice.fallbacks) == ("bedrock", True, ())


def test_unknown_provider_prefix_is_a_config_error() -> None:
    with pytest.raises(AIConfigError, match="cannot use model"):
        build_model("not-a-provider:model")


def test_public_providers_still_go_through_pydantic_ai(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    model = build_model("openai:gpt-6-luna")
    assert model.system == "openai"

# Design note: enterprise LLM routes and redaction (B8)

Status: implemented. User documentation: "Enterprise routes" and "Redaction" in
`Docs/intelligence-and-ai.md`; data flow in `SECURITY.md` item 11.

## Installed pydantic-ai (2.55.0): what it offers

| Route | Model prefix | pydantic-ai provider | Auth it supports |
|---|---|---|---|
| AWS Bedrock | `bedrock:` (Converse API) | `BedrockProvider` (needs `boto3`, extra `pydantic-ai-slim[bedrock]`) | explicit keys, `AWS_BEARER_TOKEN_BEDROCK`, or boto3's default chain; region required |
| Azure OpenAI | `azure:` (chat completions; `azure-responses:` also exists) | `AzureProvider` | `AZURE_OPENAI_API_KEY`, or a prebuilt `AsyncAzureOpenAI` client (Entra ID token provider) |
| Vertex AI | `google-cloud:` (the old `google-vertex:` name is gone) | `GoogleCloudProvider` | ADC, or an API key ("express mode") when no project/location/credentials are given |

## Choices

1. **Provider names = pydantic-ai prefixes** (`bedrock`, `azure`, `google-cloud`), so
   `--model provider:id` keeps working unchanged; friendlier `--provider` aliases
   (`aws`, `azure-openai`, `vertex`, ...) map onto them.
2. **Explicit credential wiring, not environment guessing.** A `ProviderFactory` (passed to
   `infer_model(provider_factory=...)`) builds the three providers:
   - Bedrock: region from `AWS_REGION`/`AWS_DEFAULT_REGION` (clear error if missing),
     `AWS_PROFILE`, `AWS_BEARER_TOKEN_BEDROCK`; otherwise no keys are passed so boto3's
     full chain (SSO, web identity, ECS/EC2 roles) applies.
   - Azure: resource key when set; otherwise Entra ID through azure-identity's
     `DefaultAzureCredential` and `get_bearer_token_provider` for the Cognitive Services
     scope, handed to pydantic-ai as an `AsyncAzureOpenAI` client. `OPENAI_API_VERSION`
     defaults to the GA `2024-10-21`.
   - Vertex: always passes an explicit location, which forces ADC. pydantic-ai would
     otherwise silently prefer `GOOGLE_API_KEY` (Gemini API express mode) when no
     `GOOGLE_APPLICATION_CREDENTIALS` is set: data would go to a different service than
     the user chose.
   Every other provider still goes through pydantic-ai's `infer_provider`.
3. **No spill-over.** Enterprise users pick these routes to keep data in their own cloud,
   so `ProviderInfo.auto=False`: never auto-detected from ambient credentials (an
   `AWS_PROFILE` on a laptop must not start sending scan data to Bedrock), never added
   as a fallback for a public provider, and never given fallbacks themselves.
4. **Extras.** `ai-bedrock` (`pydantic-ai-slim[bedrock]`, i.e. boto3) and `ai-azure`
   (`azure-identity`) are separate so the plain `ai` extra does not grow by ~20 MB;
   Vertex needs nothing beyond `ai` (google-genai and google-auth are already there).
   Both are in `all`.
5. **Profiles and prices.** Bedrock: Claude Haiku 4.5 / Sonnet 5 / Opus 5 `us.` inference
   profiles. Azure: deployments assumed to be named after the model. Vertex: the same
   Gemini models as `google`. Prices are copied from the first-party lists and marked
   unverified: cloud contracts differ, and an unknown price would disable the USD guard.
6. **`--ai-redact paths|packages|all`** (`scan`; `--redact` on `ai analyze`):
   - One `Redactor` per run with a random HMAC key; tokens `path#<10 hex>` / `pkg#<10 hex>`
     cannot be reversed by hashing guesses, and the token map never leaves the process.
   - Masked at the points where data leaves: `ReportIndex.outbound` on every tool result,
     specialist hand-off and grounding feedback. Tokens coming back (tool arguments,
     cited ids) are unmasked in `ReportIndex.resolve`/lookups, so grounding keeps working
     against the real report; the final `AIAssessment` is restored before it is stored.
   - Paths are masked before package names so a name inside a path cannot split a token;
     names match whole words only (`openssl` but not `openssl-dev`).
   - The live analyst cannot mask package names (stage text is produced before the
     package list exists), so with `packages`/`all` it gets stage titles and numbers only.
   - Not masked, by design: vulnerability ids, versions, scores, threat/chain/step ids,
     service unit names. Documented, so nobody assumes more than is done.
7. **Tests use mocked transports, no network:** Bedrock requests are answered from a
   botocore `before-send` hook after SigV4 signing (the test checks the regional endpoint
   and the credential scope); Azure and Vertex get an `httpx2.MockTransport` through
   `ProviderFactory(http_client=...)` (the tests check the deployment URL, `api-key`
   versus Entra bearer, ADC bearer and that `GOOGLE_API_KEY` is never sent).

## Not done

- The MCP / A2A / ACP servers serve unmasked data to whatever client connects; their
  callers decide where it goes. Redaction there can follow if asked for.
- Bedrock prompt caching and extended thinking settings are not enabled for the
  Bedrock route yet (not verified against the Converse API in this version).

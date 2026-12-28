"""Client for any service with an OpenAI-compatible chat API (OpenRouter, OpenAI, Ollama or LM Studio on your own machine, and others)."""
import httpx


class LLM:
    def __init__(self, base_url: str, api_key: str, model: str):
        self.base_url, self.api_key, self.model = base_url.rstrip("/"), api_key, model

    def chat(self, messages: list, tools: list) -> tuple[dict, int]:
        body = {"model": self.model, "messages": messages, "temperature": 0}
        if tools:
            body.update(tools=tools, tool_choice="auto")
        r = httpx.post(f"{self.base_url}/chat/completions", json=body, timeout=120,
                       headers={"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})
        if r.status_code in (401, 402, 403, 429):
            reason = {401: "the API key was not accepted", 402: "not enough credit", 403: "access denied", 429: "too many requests"}[r.status_code]
            raise RuntimeError(f"AI service refused the request: {reason} ({r.status_code})")
        r.raise_for_status()
        data = r.json()
        if not data.get("choices"):
            raise RuntimeError("AI service returned no answer")
        return data["choices"][0]["message"], int((data.get("usage") or {}).get("total_tokens") or 0)

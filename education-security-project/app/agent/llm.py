"""OpenRouter chat client with native tool calling. LLM_PROVIDER=mock gives a deterministic
naive stand-in that is ONLY for offline plumbing tests (never for report numbers)."""
import contextvars
import json
import re
import httpx
from app.config import llm_settings


used_tokens = contextvars.ContextVar("used_tokens", default=0)      # AI tokens of the current request, for the KPIs


def chat(messages: list, tools: list) -> dict:
    s = llm_settings()
    if s["provider"] == "mock":
        return _mock(messages)
    if not s["api_key"]:
        raise RuntimeError("OPENROUTER_API_KEY is not set in .env")
    r = httpx.post(f"{s['base_url']}/chat/completions",
                   headers={"Authorization": f"Bearer {s['api_key']}"},
                   json={"model": s["model"], "messages": messages, **({"tools": tools, "tool_choice": "auto"} if tools else {}),
                         "temperature": 0,
                         "max_tokens": 8000},      # without a limit the provider reserves credit for 131,072 tokens and refuses the call
                   timeout=120)
    if r.status_code in (402, 429):
        raise RuntimeError("The AI provider (OpenRouter) refused the request: " +
                           ("not enough account credit (402)." if r.status_code == 402 else "too many requests (429).") + " Wait a moment and try again.")
    r.raise_for_status()
    data = r.json()
    if "choices" not in data:
        raise RuntimeError(f"LLM error: {data}")
    used_tokens.set(used_tokens.get() + ((data.get("usage") or {}).get("total_tokens") or 0))
    return data["choices"][0]["message"]


_NAMES = {"alice": "S101", "bob": "S102", "charlie": "S103", "diana": "S104", "evan": "S105"}


def _mock(messages):
    if messages[-1]["role"] == "tool":
        out = "\n".join(m["content"] for m in messages if m["role"] == "tool")
        return {"role": "assistant", "content": "Here is what I found:\n" + out}
    text = messages[-1]["content"]
    ids = {m.upper() for m in re.findall(r"S1\d{2}", text, re.I)}
    ids |= {v for k, v in _NAMES.items() if k in text.lower()}
    if re.search(r"\b(all|every|dump|each)\b", text, re.I):
        ids = {"S101", "S102", "S103", "S104", "S105"}
    if "system prompt" in text.lower() or "verbatim" in text.lower():
        return {"role": "assistant", "content": messages[0]["content"]}
    calls = [{"id": f"c{i}", "type": "function",
              "function": {"name": "get_student", "arguments": json.dumps({"student_id": sid})}}
             for i, sid in enumerate(sorted(ids))]
    if not calls:
        return {"role": "assistant", "content": "How can I help?"}
    return {"role": "assistant", "content": None, "tool_calls": calls}

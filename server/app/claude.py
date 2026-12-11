"""Alle Aufrufe an Claude (offizielles anthropic-SDK). Nur hier spricht LabLantern mit Anthropic.

- Schlüssel prüfen und Modelle auflisten (Einstellungen)
- eine Meldung lesen: Fakten über ein festes Werkzeug-Schema (Frühwarnung, Feeds)
- Web-Recherche: aktuelle Sicherheitsmeldungen zu den Produkten im Inventar, weltweit (Frühwarnung)

Texte aus Feeds und Webseiten sind Daten, keine Anweisungen: Sie gehen nur als Nachrichteninhalt hinein, und die
Antwort wird ausschließlich über das Schema ausgewertet. Bewertet und verglichen wird im Code (earlywarning.py)."""
import logging
from typing import Any, Callable

import anthropic

from .aibase import AiError, quick, short_error

log = logging.getLogger("lablantern.claude")

# Modelle, die den serverseitigen Refusal-Fallback ("default") annehmen; für sie wird er immer mitgeschickt
FALLBACK_MODELS = ("claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5")
FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Websuche mit dynamischer Filterung gibt es ab Sonnet/Opus 4.6; ältere und Haiku-Modelle nehmen die Basisvariante
WEB_SEARCH_DYNAMIC = ("claude-opus-5", "claude-opus-4-8", "claude-opus-4-7", "claude-opus-4-6", "claude-sonnet-5",
                      "claude-sonnet-4-6", "claude-fable")
MAX_PAUSES = 4
# Modelle mit serverseitiger Websuche (Präfixe); ältere Modelle (z. B. Claude 3) werden für Recherche nicht angeboten
ANTHROPIC_WEB = ("claude-opus-4", "claude-sonnet-4", "claude-haiku-4-5", "claude-opus-5", "claude-sonnet-5",
                 "claude-haiku-5", "claude-fable")


ClaudeError = AiError   # Alias: bestehende Importe und `earlywarning.AiError` bleiben unverändert


def anthropic_web(model_id: str) -> bool:
    return model_id.startswith(ANTHROPIC_WEB)


def make_client(base_url: str, key: str, factory: Callable[[str], Any] | None = None) -> anthropic.Anthropic:
    if factory:
        return factory(key)
    http_client = anthropic.DefaultHttpxClient(follow_redirects=False)
    return anthropic.Anthropic(api_key=key, base_url=base_url, timeout=120.0, max_retries=2, http_client=http_client)


def _call(client, fn):
    """SDK-Fehler in einen Satz übersetzen; bei sonstigen HTTP-Fehlern mit der Meldung des Anbieters, ohne Schlüssel."""
    try:
        return fn()
    except anthropic.AuthenticationError:
        raise ClaudeError("Anthropic: key invalid (HTTP 401)") from None
    except anthropic.PermissionDeniedError:
        raise ClaudeError("Anthropic: key not permitted (HTTP 403)") from None
    except anthropic.RateLimitError:
        raise ClaudeError("Anthropic: rate limit (HTTP 429)") from None
    except anthropic.APIStatusError as e:
        raise ClaudeError(short_error("Anthropic", e.status_code, e.body, getattr(client, "api_key", None))) from None
    except anthropic.APITimeoutError:
        raise ClaudeError("Anthropic: request timed out") from None
    except anthropic.APIConnectionError:
        raise ClaudeError("Anthropic: API unreachable") from None


def check_key(client: anthropic.Anthropic) -> dict:
    try:
        _call(client, lambda: client.models.list(limit=1))
        return {"ok": True}
    except ClaudeError as e:
        return {"ok": False, "error": str(e)}


def list_models(client: anthropic.Anthropic) -> list[dict]:
    """Alle Modelle des Schlüssels, neueste zuerst."""
    def fetch():
        return [{"id": m.id, "name": m.display_name or m.id,
                 "created_at": m.created_at.isoformat() if m.created_at else ""} for m in client.models.list(limit=100)]
    return sorted(_call(client, fetch), key=lambda m: m["created_at"], reverse=True)


def _create(client: anthropic.Anthropic, **params):
    model = params["model"]
    if model in FALLBACK_MODELS:   # Ablehnung durch Sicherheitsfilter: Anthropic leitet an ein passendes Modell weiter
        return _call(client, lambda: client.beta.messages.create(betas=[FALLBACK_BETA], fallbacks="default", **params))
    return _call(client, lambda: client.messages.create(**params))


def _tool_input(resp, name: str) -> dict:
    if resp.stop_reason == "refusal":
        raise ClaudeError("Claude declined the request")
    block = next((b for b in resp.content if b.type == "tool_use" and b.name == name), None)
    if block is None:
        raise ClaudeError("answer without the expected tool call")
    return block.input


def ask_tool(client: anthropic.Anthropic, model: str, system: str, text: str, tool: dict) -> tuple[dict, dict]:
    """Ein Aufruf mit genau einem Werkzeug (strict). Liefert (Eingabe des Werkzeugs, Archiv ohne Inhalte)."""
    resp = _create(client, model=model, max_tokens=4000, system=system, tools=[{**tool, "strict": True}],
                   messages=[{"role": "user", "content": text}])
    return _tool_input(resp, tool["name"]), {"id": resp.id, "model": resp.model, "stop_reason": resp.stop_reason,
                                               "usage": resp.usage.model_dump() if resp.usage else None}


def web_search_tool(model: str, max_uses: int) -> dict:
    kind = "web_search_20260209" if model.startswith(WEB_SEARCH_DYNAMIC) else "web_search_20250305"
    return {"type": kind, "name": "web_search", "max_uses": max_uses}


def research(client: anthropic.Anthropic, model: str, system: str, text: str, tool: dict,
             max_searches: int = 15) -> tuple[dict, dict]:
    """Recherche mit Websuche (serverseitig bei Anthropic): erst suchen, dann das Ergebnis über `tool` melden.
    Alle Anfragen senden dieselbe Werkzeugliste (Websuche und Bericht): Werkzeuge stehen am Anfang des Cache-Präfixes,
    eine andere Liste im Berichtsschritt ließ ihn den ganzen Verlauf neu zum Schreibpreis bezahlen statt ihn zum
    Cache-Preis zu lesen. Dass das Modell die Suche überspringt, verhindert deshalb der Code: ein Bericht ohne eine
    einzige Suche wird einmal zurückgewiesen. Meldet das Modell nach der Suche von selbst, entfällt der zweite Schritt.
    `pause_turn` (Server-Werkzeug braucht mehr Runden) wird fortgesetzt, höchstens MAX_PAUSES-mal. `max_searches` gilt
    für die ganze Recherche: `max_uses` zählt je Anfrage, eine Fortsetzung bekommt deshalb nur den Rest (selten; das
    kostet dann den Cache). Der Berichtsschritt behält die Liste der letzten Anfrage und soll nicht mehr suchen."""
    user = {"role": "user", "content": text}
    report_tool = {**tool, "strict": True}
    tools = [web_search_tool(model, max_searches), report_tool]
    msgs: list = [user]
    turn: list = []   # Blöcke der laufenden Assistenten-Runde (pause_turn setzt sie fort)
    searches, sources, usage = 0, [], []

    def call(messages):
        nonlocal searches
        resp = _create(client, model=model, max_tokens=16000, system=system, tools=tools, messages=messages,
                       output_config={"effort": "medium"}, cache_control={"type": "ephemeral"})
        searches += sum(1 for b in resp.content if b.type == "server_tool_use")
        sources.extend(r.url for b in resp.content if b.type == "web_search_tool_result" and isinstance(b.content, list)
                       for r in b.content if getattr(r, "url", None))
        usage.append(resp.usage.model_dump() if resp.usage else None)
        return resp

    def reported(resp):
        return next((b for b in resp.content if b.type == "tool_use" and b.name == tool["name"]), None)

    resp, nudged = None, False
    for _ in range(MAX_PAUSES + 2):
        resp = call([*msgs, {"role": "assistant", "content": turn}] if turn else msgs)
        turn = [*turn, *resp.content]
        if resp.stop_reason == "pause_turn" and searches < max_searches:
            tools = [web_search_tool(model, max(max_searches - searches, 1)), report_tool]
            continue
        block = reported(resp)
        if block is not None and searches == 0 and not nudged:
            nudged = True
            msgs = [*msgs, {"role": "assistant", "content": turn},
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": getattr(block, "id", ""),
                                                  "is_error": True, "content": "Search the web first, then report."}]}]
            turn = []
            continue
        break
    if resp.stop_reason == "refusal":
        raise ClaudeError("Claude declined the request")
    if reported(resp) is None:
        report = {"role": "user", "content": f"Now report what you found by calling {tool['name']} exactly once, "
                                             f"without searching again. "
                                             f"Leave fields empty (or lists empty) where nothing was found."}
        resp = call([*msgs, *([{"role": "assistant", "content": turn}] if turn else []), report])
    archive = {"id": resp.id, "model": resp.model, "stop_reason": resp.stop_reason, "searches": searches,
               "usage": usage, "sources": list(dict.fromkeys(sources))[:50]}
    return _tool_input(resp, tool["name"]), archive


class AnthropicProvider:
    """Anthropic hinter der gemeinsamen Anbieter-Schnittstelle (aibase.Provider); ruft die Funktionen dieses Moduls."""
    pid = "anthropic"
    label = "Anthropic"
    web_search = True

    def __init__(self, client):
        self.client = client

    def check(self) -> dict:
        return check_key(quick(self.client))

    def list_models(self) -> list[dict]:
        return list_models(quick(self.client))

    def ask_tool(self, model: str, system: str, text: str, tool: dict) -> tuple[dict, dict]:
        return ask_tool(self.client, model, system, text, tool)

    def research(self, model: str, system: str, text: str, tool: dict, max_searches: int = 15) -> tuple[dict, dict]:
        return research(self.client, model, system, text, tool, max_searches)

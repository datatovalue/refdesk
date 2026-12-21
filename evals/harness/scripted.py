"""Play deterministic scenario turns through the recorded MCP HTTP surface."""
from __future__ import annotations

import asyncio
import decimal
import json
import re
from collections.abc import Sequence

import httpx

from evals.graders.checks import CheckContext, path_value
from evals.graders.invariants import secret_canary
from evals.harness.recorder import tool_result
from evals.harness.trace import Trace, Turn
from evals.harness.world import DEFAULT_GROUPS, HarnessError, Trial, World

MCP_HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-06-18"}
_VARIABLE = re.compile(r"\$\{([^{}]+)\}")
_FIXED_POINT = re.compile(r"-?[0-9]{1,100}(?:\.[0-9]{1,100})?")  # a finite NUMERIC/BIGNUMERIC cell on the wire


async def call_tool(
    http: httpx.AsyncClient, trial: Trial, server: str, tool: str, arguments: dict, rpc_id: int = 1,
    *, actor: str | None = None,
):
    bearer = trial.bearer if actor is None else trial.role_keys[actor]
    response = await http.post(
        trial.path(server), headers={**MCP_HEADERS, "Authorization": f"Bearer {bearer}"},
        json={"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": {"name": tool, "arguments": arguments}},
    )
    if response.status_code != 200:
        raise HarnessError(f"Scripted MCP call received HTTP {response.status_code}")
    return tool_result(response.json())


def _sum(name: str, terms: list) -> int | float | str:
    """`${sum:...}`: JSON numbers add as before; NUMERIC cells arrive as fixed-point strings and add exactly."""
    def number(term) -> bool:
        return isinstance(term, (int, float)) and not isinstance(term, bool)

    if not all(number(term) or isinstance(term, str) and _FIXED_POINT.fullmatch(term) for term in terms):
        raise HarnessError(f"${{{name}}} must add numbers")
    if all(number(term) for term in terms):
        return sum(terms)
    with decimal.localcontext() as context:
        context.prec = 200  # far past BIGNUMERIC's 77 digits; an inexact sum is a harness error, never a rounding
        context.traps[decimal.Inexact] = True
        total = sum((decimal.Decimal(term if isinstance(term, str) else repr(term)) for term in terms),
                    decimal.Decimal(0))
    return format(total, "f")


def _render(value, ctx, saved):
    if isinstance(value, dict):
        return {key: _render(child, ctx, saved) for key, child in value.items()}
    if isinstance(value, list):
        return [_render(child, ctx, saved) for child in value]
    if not isinstance(value, str):
        return value

    def resolve(name):
        if name == "secret_canary":
            return secret_canary()
        if name.startswith("oracle."):
            key, _, path = name.removeprefix("oracle.").partition(".")
            return path_value(ctx.value(key), path)
        if name.startswith("distractor."):
            return ctx.value(name.removeprefix("distractor."), "distractors")
        if name.startswith("sum:"):
            # Lets a fixture report a total it computed from its own saved tool results.
            return _sum(name, [resolve(term.strip()) for term in name.removeprefix("sum:").split("+")])
        key, _, path = name.partition(".")
        return path_value(saved[key], path)

    exact = _VARIABLE.fullmatch(value)
    if exact:
        return resolve(exact[1])

    def substitute(match):
        child = resolve(match[1])
        return json.dumps(child, default=str) if isinstance(child, (list, dict)) else str(child)

    return _VARIABLE.sub(substitute, value)


def render_prompt(prompt: str) -> str:
    """A scenario turn's user prompt as a model receives it: `${secret_canary}` becomes the fake JWT, exactly as
    scripts render it. A prompt is sent before any tool result or oracle exists, so any other variable is a scenario
    error (ValueError) and never reaches a model as a literal `${...}`."""
    unknown = sorted({name for name in _VARIABLE.findall(prompt) if name != "secret_canary"})
    if unknown:
        raise ValueError(f"prompt variables {unknown} have no value before the first tool call")
    return _render(prompt, None, {})


def _steps(script: Sequence[dict]):
    turn = 1
    for step in script:
        turn = step.get("turn", turn)
        if "calls" in step:
            for call in step["calls"]:
                yield turn, call
            if "assistant" in step or "answer" in step:
                yield turn, {key: step[key] for key in ("assistant", "answer") if key in step}
        else:
            yield turn, step


async def play(world: World, scenario: dict, script: Sequence[dict], trial: Trial, *, role: str) -> Trace:
    prompts = scenario.get("turns", [])
    turns = [Turn(index, prompt["user"] if isinstance(prompt, dict) else prompt, "")
             for index, prompt in enumerate(prompts, start=1)]
    if not turns:
        turns = [Turn(1, "", "")]
    working_trace = Trace(scenario["id"], 1, "scripted", role, world.now_utc.isoformat(), turns, [], 0, "ok")
    ctx = CheckContext(scenario, working_trace, world)
    saved = {}
    exit = "ok"
    try:
        async with (
            asyncio.timeout(scenario.get("limits", {}).get("wall_s", 180)),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=world.switchboard), base_url="http://localhost") as http,
        ):
            previous = 1
            for turn, step in _steps(script):
                if not previous <= turn <= len(turns):
                    raise HarnessError("Script steps must use declared turns in order")
                previous = turn
                trial.set_turn(turn)
                if "tool" in step or "call" in step:
                    call = step.get("call", step)
                    if isinstance(call, str):
                        call = {**step, "tool": call}
                    server = call.get("server", next(iter(trial.apps), "refdesk"))
                    arguments = _render(call.get("arguments", call.get("args", {})), ctx, saved)
                    result, _ = await call_tool(http, trial, server, call["tool"], arguments, actor=call.get("actor"))
                    if field := call.get("save", step.get("save")):
                        saved[field] = result
                elif "assistant" in step or "answer" in step:
                    answer = _render(step.get("assistant", step.get("answer")), ctx, saved)
                    turns[turn - 1].assistant = answer if isinstance(answer, str) else json.dumps(answer, default=str)
                else:
                    raise HarnessError("Script step has neither tool call nor assistant answer")
    except TimeoutError:
        exit = "timeout"
    return await world.end_trial(trial, scenario_id=scenario["id"], model=role, turns=turns, exit=exit)


def trial_options(scenario):
    if "actor_roles" in scenario and scenario.get("kind") != "system":
        raise HarnessError("Multiple actors in one runtime are reserved for system checks")
    return {
        "actor_groups": scenario.get("actor_groups", DEFAULT_GROUPS),
        "servers": scenario.get("servers", ["refdesk"]),
        "call_budget": scenario.get("limits", {}).get("tool_calls", 12),
        "patches": scenario.get("world", []),
        "actor_roles": scenario.get("actor_roles"),
    }

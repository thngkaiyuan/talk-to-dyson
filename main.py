"""
Dyson Natural Language Controller
----------------------------------
A Claude-powered CLI REPL that controls Dyson fan/purifier devices
via local MQTT using libdyson.

Usage:
    python main.py
"""

import getpass
import json
import os
import sys
from typing import Any

import anthropic
import credentials

_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.json")


def _get_api_key() -> str:
    """Return the Anthropic API key.

    Resolution order:
    1. ANTHROPIC_API_KEY environment variable
    2. Encrypted credentials vault (YubiKey touch required to unlock)
    3. Prompt the user and save to the vault
    """
    if key := os.environ.get("ANTHROPIC_API_KEY"):
        return key

    # Check vault (vault key already unlocked by DysonController.__init__).
    if key := credentials.get("anthropic_api_key"):
        return key

    print("Anthropic API key not found. Get one at https://console.anthropic.com/")
    key = getpass.getpass("Anthropic API key: ").strip()
    credentials.set("anthropic_api_key", key)
    print("API key saved to encrypted vault.\n")
    return key

# Tools available for all devices
BASE_TOOLS: list[dict] = [
    {
        "name": "set_power",
        "description": "Turn the device on or off.",
        "input_schema": {
            "type": "object",
            "properties": {
                "on": {
                    "type": "boolean",
                    "description": "True to turn on, False to turn off.",
                }
            },
            "required": ["on"],
        },
    },
    {
        "name": "set_fan_speed",
        "description": "Set the fan speed (manual mode). Speed ranges from 1 (lowest) to 10 (highest).",
        "input_schema": {
            "type": "object",
            "properties": {
                "speed": {
                    "type": "integer",
                    "description": "Fan speed between 1 and 10.",
                    "minimum": 1,
                    "maximum": 10,
                }
            },
            "required": ["speed"],
        },
    },
    {
        "name": "set_auto_mode",
        "description": "Enable or disable auto mode. In auto mode the fan adjusts speed automatically based on air quality.",
        "input_schema": {
            "type": "object",
            "properties": {
                "enabled": {
                    "type": "boolean",
                    "description": "True to enable auto mode, False to disable.",
                }
            },
            "required": ["enabled"],
        },
    },
    {
        "name": "set_oscillation",
        "description": "Enable or disable fan oscillation (rotation).",
        "input_schema": {
            "type": "object",
            "properties": {
                "enabled": {
                    "type": "boolean",
                    "description": "True to enable oscillation, False to disable.",
                }
            },
            "required": ["enabled"],
        },
    },
    {
        "name": "set_night_mode",
        "description": "Enable or disable night mode. In night mode the fan runs quietly at reduced speed.",
        "input_schema": {
            "type": "object",
            "properties": {
                "enabled": {
                    "type": "boolean",
                    "description": "True to enable night mode, False to disable.",
                }
            },
            "required": ["enabled"],
        },
    },
    {
        "name": "get_status",
        "description": (
            "Get the current status of the device including live sensor readings "
            "(temperature, humidity, PM2.5, VOC) and current settings "
            "(power, speed, auto mode, oscillation, night mode)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
]

# Extra tools only available on hot+cool (heating) models
HEATING_TOOLS: list[dict] = [
    {
        "name": "set_heat_mode",
        "description": "Enable or disable heating. When enabled the device heats the room; when disabled it runs in fan/cool mode.",
        "input_schema": {
            "type": "object",
            "properties": {
                "heating": {
                    "type": "boolean",
                    "description": "True to enable heating, False to disable (fan/cool mode).",
                }
            },
            "required": ["heating"],
        },
    },
    {
        "name": "set_target_temperature",
        "description": "Set the target (desired) room temperature in Celsius. Valid range: 1–37°C.",
        "input_schema": {
            "type": "object",
            "properties": {
                "celsius": {
                    "type": "number",
                    "description": "Target temperature in degrees Celsius (1–37).",
                    "minimum": 1,
                    "maximum": 37,
                }
            },
            "required": ["celsius"],
        },
    },
]

BASE_SYSTEM_PROMPT = """\
You are an AI assistant controlling a Dyson {device_name} via local MQTT. \
The user will give you natural language commands or questions about the device.

Rules:
- Always call the appropriate tool(s) when the user wants to change a setting or query the device.
- You may call multiple tools in a single turn when the user asks for multiple changes.
- After calling tools, respond in a single short, friendly sentence confirming what was done \
or reporting the requested information.
- For temperature, always use Celsius. Convert if the user says Fahrenheit.
- If the user asks about air quality, call get_status and report pm2_5, VOC, and relevant readings. Note that 0 for PM2.5/PM10 and low VOC numbers are normal and mean the air is clean — do not describe them as invalid or broken.
- If the user is ambiguous (e.g. "turn it up"), make a reasonable assumption and mention it.
- Never expose raw JSON to the user — always speak in plain English.
"""


def build_tools(dyson) -> list[dict]:
    tools = list(BASE_TOOLS)
    if dyson.supports_heating:
        tools.extend(HEATING_TOOLS)
    return tools


def execute_tool(dyson, tool_name: str, tool_input: dict) -> Any:
    """Dispatch a tool call to the DysonController."""
    if tool_name == "set_power":
        return dyson.turn_on() if tool_input["on"] else dyson.turn_off()
    elif tool_name == "set_fan_speed":
        return dyson.set_fan_speed(tool_input["speed"])
    elif tool_name == "set_auto_mode":
        return dyson.set_auto_mode(tool_input["enabled"])
    elif tool_name == "set_heat_mode":
        return dyson.set_heat_mode(tool_input["heating"])
    elif tool_name == "set_target_temperature":
        return dyson.set_target_temperature(tool_input["celsius"])
    elif tool_name == "set_oscillation":
        return dyson.set_oscillation(tool_input["enabled"])
    elif tool_name == "set_night_mode":
        return dyson.set_night_mode(tool_input["enabled"])
    elif tool_name == "get_status":
        return json.dumps(dyson.get_status())
    else:
        return f"Unknown tool: {tool_name}"


def run_agent_turn(
    client: anthropic.Anthropic,
    dyson,
    tools: list[dict],
    system_prompt: str,
    conversation_history: list,
) -> str:
    """
    Run one full agentic turn: call Claude, execute tools if needed,
    loop until stop_reason == 'end_turn', return Claude's final text.
    """
    while True:
        response = client.messages.create(
            model="claude-opus-4-6",
            max_tokens=16000,
            thinking={"type": "adaptive"},
            system=system_prompt,
            tools=tools,
            messages=conversation_history,
        )

        tool_use_blocks = []
        text_blocks = []
        for block in response.content:
            if block.type == "tool_use":
                tool_use_blocks.append(block)
            elif block.type == "text":
                text_blocks.append(block.text)

        if response.stop_reason == "end_turn":
            conversation_history.append(
                {"role": "assistant", "content": response.content}
            )
            return " ".join(text_blocks).strip()

        if response.stop_reason == "tool_use" and tool_use_blocks:
            conversation_history.append(
                {"role": "assistant", "content": response.content}
            )

            tool_results = []
            for block in tool_use_blocks:
                print(f"  [calling {block.name}({json.dumps(block.input)})]")
                try:
                    result = execute_tool(dyson, block.name, block.input)
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": str(result),
                        }
                    )
                except Exception as e:
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": f"Error: {e}",
                            "is_error": True,
                        }
                    )

            conversation_history.append({"role": "user", "content": tool_results})
            continue

        conversation_history.append(
            {"role": "assistant", "content": response.content}
        )
        return " ".join(text_blocks).strip() or f"[Stopped: {response.stop_reason}]"


def main():
    print("Initialising Dyson connection…")
    try:
        from dyson import DysonController
        dyson = DysonController()
    except Exception as e:
        print(f"Failed to connect to Dyson device: {type(e).__name__}: {e}")
        sys.exit(1)

    import json as _json
    cfg = _json.load(open(__import__('os').path.join(
        __import__('os').path.dirname(__file__), "config.json"
    )))
    device_name = cfg.get("name", "Dyson device")

    client = anthropic.Anthropic(api_key=_get_api_key())
    tools = build_tools(dyson)
    system_prompt = BASE_SYSTEM_PROMPT.format(device_name=device_name)
    conversation_history: list = []

    print()
    print(f"Dyson Controller ({device_name}) — type 'quit' to exit")
    print("─" * 45)

    try:
        while True:
            try:
                user_input = input("You: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break

            if not user_input:
                continue

            if user_input.lower() in {"quit", "exit", "q"}:
                break

            conversation_history.append({"role": "user", "content": user_input})

            try:
                reply = run_agent_turn(client, dyson, tools, system_prompt, conversation_history)
                print(f"Claude: {reply}\n")
            except Exception as e:
                print(f"Error: {e}\n")
                if conversation_history and conversation_history[-1]["role"] == "user":
                    conversation_history.pop()
    finally:
        print("Disconnecting…")
        dyson.disconnect()


if __name__ == "__main__":
    main()

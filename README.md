# Dyson Natural Language Controller

Control your Dyson fan/purifier with plain English. Type commands like "set heat mode to 24 degrees and turn on oscillation" — Claude interprets them, calls the right controls, and confirms in plain language. The fan is controlled locally over MQTT; no cloud round-trip after initial setup.

---

## Demo

```
You: turn on heat mode and set target to 23 degrees
  [calling set_heat_mode({"heating": true})]
  [calling set_target_temperature({"celsius": 23})]
Claude: Done — heat mode is on and the target temperature is set to 23°C.

You: turn it down a bit and stop oscillating
  [calling set_target_temperature({"celsius": 21})]
  [calling set_oscillation({"oscillate": false})]
Claude: Target temperature lowered to 21°C and oscillation is off.

You: what's the air quality like?
  [calling get_status()]
Claude: The air quality looks good — PM2.5 is at 3 µg/m³, VOC index 1.0,
        humidity 52%, temperature 22°C. Fan is on at speed 3.
```

---

## Requirements

- Python 3.11+
- A Dyson fan/purifier supported by [libdyson-neon](https://github.com/libdyson-wg/libdyson-neon)
- An [Anthropic API key](https://console.anthropic.com/)
- Your Dyson account credentials (email + password) for first-run setup
- *(Optional)* YubiKey with a PIV ECCP384 keypair in slot 9d — for hardware-backed credential encryption (`ykman piv keys generate --algorithm ECCP384 --touch-policy always 9d`)

---

## Quick Start

```bash
pip install -r requirements.txt
python main.py
```

**First run** — the program will ask you to:
1. Choose a credential storage backend (plaintext or YubiKey — see below)
2. Enter your Dyson account email and region
3. Enter the OTP code sent to your email, then your password
4. Select your device (if you have multiple)
5. Enter your Anthropic API key

After setup, `config.json` and your credential file are created locally. Subsequent runs start directly into the chat loop.

---

## Credential storage

On first run you are prompted to choose how credentials are stored:

| Option | File | Security |
|--------|------|----------|
| **Plaintext** | `credentials.json` | chmod 0600; protected by OS file permissions |
| **YubiKey** | `credentials.enc` + `vault_key.enc` | Fernet-encrypted; key wrapped with ECIES/ECCP384; decryption requires physical YubiKey touch |

The backend is auto-detected on subsequent runs — no re-prompting. Either file is gitignored and never committed.

For a full description of the YubiKey encryption scheme see [DESIGN.md](DESIGN.md).

---

## Device support

Tested on the **Dyson Pure Hot+Cool** (HP09 / product type `527K`). Other Dyson Pure Hot+Cool models and purifiers supported by libdyson-neon should work. Heating controls are only shown if the connected device supports them.

For the full product-type mapping and known limitations see [DESIGN.md](DESIGN.md).

---

## Technical details

Architecture, security model, encryption scheme, agentic loop design, and known limitations are documented in [DESIGN.md](DESIGN.md).

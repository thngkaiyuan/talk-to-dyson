# Dyson Natural Language Controller — Design Documentation

## Overview

A Python CLI REPL that lets you control a Dyson fan/purifier using natural language. You type commands like "set heat mode to 24 degrees and turn on oscillation"; Claude interprets them, calls the appropriate tools, and confirms in plain English. The fan is controlled locally over MQTT — no cloud round-trip after the initial setup.

```
You: turn on heat mode and set target to 23 degrees
  [calling set_heat_mode({"heating": true})]
  [calling set_target_temperature({"celsius": 23})]
Claude: Done — heat mode is on and the target temperature is set to 23°C.
```

---

## Repository layout

```
dyson-controller/
├── main.py              # Entry point: REPL loop + Claude agentic tool loop
├── dyson.py             # DysonController: wraps libdyson for local MQTT control
├── credentials.py       # Pluggable credentials vault (plaintext or YubiKey ECIES)
├── README.md            # User-facing documentation
├── .gitignore           # Excludes all credential and config files
├── requirements.txt
│
│   ── created on first run (all gitignored) ──
├── config.json          # Non-sensitive device info (serial, product type)
├── credentials.json     # Plaintext backend: credential store (chmod 0600)
├── credentials.enc      # YubiKey backend: Fernet-encrypted credential store
├── vault_key.enc        # YubiKey backend: Fernet key wrapped with ECIES
└── piv_public_key.pem   # YubiKey backend: auto-exported from slot 9d on first run
```

All files created on first run are gitignored. `piv_public_key.pem` is auto-exported from the user's own YubiKey during YubiKey backend setup — it is device-specific and should not be committed.

---

## Component responsibilities

### `main.py`
- Owns the REPL loop (`input()` → Claude → print)
- Defines the tool schemas exposed to Claude (`BASE_TOOLS`, `HEATING_TOOLS`)
- Runs the agentic loop: calls `client.messages.create()`, dispatches tool calls, feeds results back, loops until `stop_reason == "end_turn"`
- Calls `_get_api_key()` to retrieve the Anthropic API key from the vault

### `dyson.py`
- `DysonController`: thin wrapper around `libdyson` device objects
- On construction: loads config, runs first-run setup if needed, resolves the device IP via mDNS, connects over MQTT
- Exposes simple methods (`turn_on`, `set_fan_speed`, `set_heat_mode`, etc.) that `main.py` dispatches tool calls to
- `_make_device()`: handles the product-type → device class mapping, including a prefix-based fallback for unregistered product types (e.g. `527K`)
- `_first_run_setup()`: interactive Dyson cloud auth to get device credentials; stores them in the vault

### `credentials.py`
Single-responsibility module: read/write a JSON credential store using one of two pluggable backends.

- `get(key)` / `set(key, value)` / `delete(key)`: simple dict-like public API (unchanged regardless of backend)
- `_get_backend()`: auto-detects the backend from existing files (`credentials.json` → plaintext; `vault_key.enc` → yubikey); prompts the user once on a fresh install via `_prompt_backend()`
- All credential data is cached in `_data_cache` after the first access — no disk reads or YubiKey touches on subsequent calls within a session

**Plaintext backend** (`credentials.json`):
- `_plaintext_load_raw()` / `_plaintext_save_raw()`: read/write a JSON file; `chmod 0600` on every write

**YubiKey backend** (`credentials.enc` + `vault_key.enc`):
- `_yubikey_load_raw()` / `_yubikey_save_raw()`: Fernet encrypt/decrypt; key cached in `_key_cache` after first touch
- `_ecies_encrypt()` / `_ecies_decrypt_yubikey()`: ECIES helpers using ECCP384 + HKDF-SHA384 + AES-256-GCM
- `_initialize_vault()`: called when `vault_key.enc` is absent — raises an error if `credentials.enc` exists (unrecoverable state), otherwise generates a fresh Fernet key and wraps it with the YubiKey public key
- The vault file (`credentials.enc`) is only rewritten when credentials change

---

## Security model

### Plaintext backend

`credentials.json` is written with `chmod 0600` (owner-read/write only). Security relies entirely on OS file-permission enforcement — root or the file owner can read it. This is appropriate for single-user machines where OS-level isolation is sufficient. It is not suitable for multi-user systems or environments where other processes run as the same UID.

### YubiKey backend (ECIES)

The main threat is **local credential theft** — another process or user on the same machine reading credentials from disk. The YubiKey backend protects against this at two levels:

1. **Vault file** (`credentials.enc`): Fernet-encrypted. Useless without the vault key.
2. **Vault key** (`vault_key.enc`): RSA-ECIES encrypted to the YubiKey's ECCP384 public key. Decryption requires the physical YubiKey to be present *and* touched.

Stealing the vault file alone is not enough. Stealing `vault_key.enc` is also not enough. An attacker needs both files *and* physical possession of the YubiKey *and* the ability to trigger a touch event (i.e., physical access to the machine while the YubiKey is plugged in). A pure software attacker — malware, a compromised process, remote access — cannot decrypt the vault.

### Encryption scheme (ECIES over ECCP384)

The vault key is protected using **ECIES** (Elliptic Curve Integrated Encryption Scheme):

```
Vault setup (one-time, no touch required):
  ephemeral_priv, ephemeral_pub ← generate_private_key(SECP384R1)   [software]
  shared_secret ← ECDH(ephemeral_priv, yubikey_pub)                 [software]
  aes_key ← HKDF-SHA384(shared_secret, info="dyson-controller vault key v1")
  vault_key.enc ← ephemeral_pub (97 B) || nonce (12 B) || AES-256-GCM(aes_key, fernet_key)

Each run (touch required):
  shared_secret ← PivSession.calculate_secret(slot_9d, ephemeral_pub)  [YubiKey — touch!]
  aes_key ← HKDF-SHA384(shared_secret, ...)
  fernet_key ← AES-256-GCM decrypt(aes_key, nonce, ct)
```

The YubiKey's ECCP384 private key is generated on-device (`ykman piv keys generate`) and **never exported**. The ECDH operation happens inside the YubiKey hardware; the private key never touches RAM. Touch policy `ALWAYS` is baked in at key generation time — the hardware refuses `calculate_secret` without a physical touch regardless of what software requests.

ECCP384 (NIST P-384) provides ~192 bits of security, exceeding RSA-4096 (~140 bits). RSA-4096 is not supported on YubiKey 4 hardware anyway.

### What is stored where

**Plaintext backend:**

| Secret | Location | Protection |
|--------|----------|------------|
| Dyson MQTT credential | `credentials.json` | chmod 0600; OS file permissions |
| Dyson account auth token | `credentials.json` | chmod 0600; OS file permissions |
| Anthropic API key | `credentials.json` | chmod 0600; OS file permissions |
| Device serial, product type, name | `config.json` | Plaintext (not sensitive) |

**YubiKey backend:**

| Secret | Location | Protection |
|--------|----------|------------|
| Dyson MQTT credential | `credentials.enc` | Fernet encryption (AES-128-CBC + HMAC-SHA256) |
| Dyson account auth token | `credentials.enc` | Fernet encryption |
| Anthropic API key | `credentials.enc` | Fernet encryption |
| Fernet vault key | `vault_key.enc` | ECIES / ECCP384 — decryption requires YubiKey touch |
| YubiKey ECCP384 public key | `piv_public_key.pem` | Not sensitive — public key only |
| YubiKey ECCP384 private key | YubiKey hardware (slot 9d) | Never exported; touch-protected |
| Device serial, product type, name | `config.json` | Plaintext (not sensitive) |

### Touch behaviour
- **Normal run**: exactly **1 touch**, to decrypt the vault key. After that, all credential access is in-memory for the duration of the session.
- **First-ever run** (no `vault_key.enc` yet): 0 touches — the public key is exported from the YubiKey (no touch required) and vault creation uses it for encryption only; subsequent runs require 1 touch.

### YubiKey slot and key details
- **Slot**: 9d (Key Management) — the PIV standard slot for encryption/key-agreement operations
- **Algorithm**: ECCP384 (NIST P-384)
- **Pin policy**: NEVER — no PIN required (the device is assumed to be in the user's physical possession)
- **Touch policy**: ALWAYS — every `calculate_secret` call requires a physical touch, enforced in hardware

### Migration history (for context)
Credentials went through four storage generations:
1. **Plaintext `config.json`** — original prototype
2. **Per-item secure Keychain** — each credential stored as a separate Keychain item with `kSecKeychainPromptRequirePassphrase`; caused 9+ prompts per run because the migration-detection code couldn't distinguish new secure items from old ones
3. **Fernet vault + Keychain key** — single Keychain item (the vault key) + encrypted file; intended 1 prompt per run, but macOS silently added the creating Python process to the Keychain ACL's trusted-application list, meaning the prompt was never shown
4. **Fernet vault + YubiKey ECIES** (current) — vault key encrypted to YubiKey public key; decryption requires hardware touch; no macOS ACL involved

---

## Device support

The code uses [libdyson-neon](https://github.com/libdyson-wg/libdyson-neon), a community fork of the original `libdyson` library. Key differences from the original `libdyson`:

- **API provisioning**: Dyson's cloud API requires a `GET /v1/provisioningservice/application/Android/version` call before login endpoints will respond. libdyson-neon adds this automatically; the original library does not, causing `DysonInvalidAuth` on the very first request.
- **Unified device classes**: Formaldehyde variants are no longer separate classes. `DysonPureCoolFormaldehyde` → `DysonPureCool`; `DysonPurifierHumidifyCoolFormaldehyde` and `DysonPureHumidifyCool` → `DysonPurifierHumidifyCool`.

### Product type mapping
Dyson product types are numeric strings like `527K`, `438E`, `358`. `libdyson.get_device()` handles registered types; `_make_device()` applies a prefix fallback for unregistered variants:

| Prefix | Class | Examples |
|--------|-------|---------|
| `527` | `DysonPureHotCool` | 527K (Hot+Cool Formaldehyde) |
| `455` | `DysonPureHotCoolLink` | HP04 |
| `438E` | `DysonPureCool` | TP09 (Formaldehyde) |
| `438` | `DysonPureCool` | TP07 |
| `520` | `DysonPureCool` | TP04 |
| `475`, `469` | `DysonPureCoolLink` | TP02/TP03 |
| `358E` | `DysonPurifierHumidifyCool` | PH04 (Formaldehyde) |
| `358` | `DysonPurifierHumidifyCool` | PH01/PH02 |

Heating capability is detected at runtime via `hasattr(device, 'enable_heat_mode')`, not by product type. If the device doesn't support it, the heating tools are not registered with Claude.

### Device discovery (IP resolution)
Dyson fans advertise via mDNS using their serial number as the hostname (e.g. serial `AB1-US-XYZ1234A` → `ab1-us-xyz1234a.local`). The code resolves this via `socket.gethostbyname()` — no manual IP entry needed as long as the fan is on the same network.

---

## Claude integration

### Model and thinking
Uses `claude-opus-4-6` with `thinking: {"type": "adaptive"}`. Adaptive thinking lets the model decide how much reasoning to apply per turn — it can handle ambiguous multi-step commands ("turn it up a bit and point it at me") without wasting tokens on simple ones ("turn off").

### Tool schema
Tools are defined as JSON schemas in `main.py`. Two sets:
- **`BASE_TOOLS`**: available on all devices — `set_power`, `set_fan_speed`, `set_auto_mode`, `set_oscillation`, `set_night_mode`, `get_status`
- **`HEATING_TOOLS`**: only added if `dyson.supports_heating` — `set_heat_mode`, `set_target_temperature`

### Agentic loop (`run_agent_turn`)
1. Append user message to `conversation_history`
2. Call `client.messages.create()` with full history + tools
3. If `stop_reason == "tool_use"`: execute all tool_use blocks in the response, append `tool_result` messages, go to step 2
4. If `stop_reason == "end_turn"`: extract text blocks, return to REPL
5. On error: the assistant message is not appended to history (prevents corrupted state)

Conversation history is kept across REPL turns so follow-up commands work ("turn it up a bit more").

### Temperature units
The system prompt instructs Claude to always use Celsius and convert if the user says Fahrenheit. `libdyson` uses Kelvin internally; the conversion is handled in `DysonController` (`set_target_temperature` converts °C → K before calling `set_heat_target`; `get_status` converts K → °C).

---

## End-to-end lifecycle: normal run

```
python main.py
│
├─ DysonController.__init__()
│  ├─ load config.json → {serial, product_type, name}
│  ├─ credentials.get("dyson_credential")
│  │  └─ credentials._load()
│  │     └─ credentials._get_key()
│  │        └─ _ecies_decrypt_yubikey(vault_key.enc)    ← ONE YubiKey touch
│  │           ├─ parse ephemeral_pub + nonce + ct from vault_key.enc
│  │           ├─ PivSession.calculate_secret(slot_9d, ephemeral_pub)  [on YubiKey]
│  │           ├─ HKDF-SHA384(shared_secret) → aes_key
│  │           └─ AES-256-GCM decrypt → fernet_key
│  │     └─ Fernet.decrypt(credentials.enc)              (all creds now in memory)
│  ├─ credential = credentials.get("dyson_credential") → cached, no touch
│  ├─ _make_device(serial, credential, product_type) → DysonPureHotCool instance
│  ├─ _resolve_ip(serial) → mDNS lookup → IP address
│  └─ device.connect(ip) → MQTT connection established; sleep(2) for state sync
│
├─ _get_api_key()
│  └─ credentials.get("anthropic_api_key") → cached, no touch
│
└─ REPL loop
   ├─ input("You: ") → user types command
   ├─ run_agent_turn(client, dyson, tools, system_prompt, history)
   │  ├─ client.messages.create(model="claude-opus-4-6", thinking=adaptive, ...)
   │  ├─ stop_reason == "tool_use":
   │  │  ├─ execute_tool(dyson, "set_heat_mode", {"heating": true})
   │  │  │  └─ dyson.set_heat_mode(True) → device.enable_heat_mode() → MQTT publish
   │  │  ├─ execute_tool(dyson, "set_target_temperature", {"celsius": 23})
   │  │  │  └─ dyson.set_target_temperature(23.0) → device.set_heat_target(296.15K)
   │  │  └─ append tool_results → loop back to messages.create()
   │  └─ stop_reason == "end_turn" → return Claude's text reply
   ├─ print("Claude: Done — heat mode on, target 23°C.")
   └─ repeat
```

### First run (no config.json)

```
python main.py
│
├─ DysonController.__init__()
│  ├─ _load_config() → None (no config.json)
│  └─ _first_run_setup()
│     ├─ input: email, region
│     ├─ DysonAccount().login_email_otp(email, region)
│     │  ├─ GET /v1/provisioningservice/application/Android/version  (unlock API)
│     │  └─ POST /v3/userregistration/email/userstatus
│     │  └─ POST /v3/userregistration/email/auth  → sends OTP email
│     ├─ input: OTP code, password
│     ├─ POST /v3/userregistration/email/verify  → returns Bearer token
│     ├─ GET /v2/provisioningservice/manifest  → device list
│     ├─ input: device selection (if multiple)
│     ├─ credentials.set("dyson_credential", device.credential)
│     │  └─ credentials._get_key(): vault_key.enc absent → _initialize_vault()
│     │     ├─ Fernet.generate_key() → fernet_key
│     │     ├─ _ecies_encrypt(fernet_key, yubikey_pub)  (no touch — public key only)
│     │     └─ write vault_key.enc
│     │  └─ Fernet.encrypt({dyson_credential: ...}) → write credentials.enc
│     ├─ credentials.set("dyson_auth_info", json.dumps(account.auth_info))
│     └─ write config.json: {serial, product_type, name}
│
└─ (continues as normal run from device.connect() onwards)
```

---

## Known limitations and future considerations

**Rate limiting**: Dyson's cloud API rate-limits by IP. If you delete `config.json` and re-run first-time setup repeatedly in a short window, you may get `DysonInvalidAuth` on the user-status check. Wait 15–30 minutes before retrying. This is an IP-based limit on Dyson's side and is unrelated to credentials.

**`dyson_auth_info` is stored but unused**: The Dyson cloud Bearer token obtained during first-run setup is saved in the vault for potential future use (e.g. re-fetching the MQTT credential without a full re-auth), but the current code never reads it back. The MQTT credential itself (`dyson_credential`) is the password used for local MQTT authentication — it is retrieved from Dyson's device manifest API during setup and does not expire in normal use. If the MQTT credential stops working, delete `config.json` and re-run to get a fresh one.

**Single-device support**: The code picks one device at setup and stores it in `config.json`. Multi-device support would require storing a list of `{serial, product_type, name, credential}` tuples, selecting per-session, or running multiple instances.

**Oscillation angles**: `set_oscillation(True)` reads the current `oscillation_angle_low` / `oscillation_angle_high` from device state. If both are equal (the device is in point-mode, not sweeping), it falls back to a `135°–225°` sweep. This avoids "enable oscillation" doing nothing when the device was in a fixed-angle state.

**Vault key rotation**: There is no automated rotation mechanism. `vault_key.enc` and `credentials.enc` are coupled — deleting `vault_key.enc` alone would make `credentials.enc` unrecoverable (you'd have the ciphertext but no way to derive the Fernet key). A proper rotation script would need to: (1) decrypt the vault via YubiKey touch to get all plaintext credentials, (2) generate a new Fernet key, (3) re-encrypt `credentials.enc`, (4) wrap the new Fernet key with `_ecies_encrypt` to produce a new `vault_key.enc`. To rotate the YubiKey keypair itself, the same process applies but using the old YubiKey for step 1 and the new public key for step 4.

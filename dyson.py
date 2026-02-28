"""
DysonController: wraps libdyson for Dyson fan/purifier devices.
Handles first-run setup, credential persistence, and MQTT control.

libdyson API notes (verified against installed package):
  - set_heat_target() takes Kelvin (274–310 K); we convert from Celsius here
  - heat_target property returns Kelvin; we convert to Celsius in get_status()
  - temperature property returns Kelvin
  - heat_mode: enable_heat_mode() / disable_heat_mode(); heat_mode_is_on property
  - PM2.5: particulate_matter_2_5; VOC: volatile_organic_compounds
"""

import getpass
import json
import os
import socket
import time

import credentials

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.json")

CELSIUS_TO_KELVIN = 273.15
# set_heat_target() accepts 274–310 K → ~0.85–36.85 °C
HEAT_TARGET_MIN_K = 274
HEAT_TARGET_MAX_K = 310


def _load_config() -> dict | None:
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH) as f:
            return json.load(f)
    return None


def _save_config(cfg: dict) -> None:
    with open(CONFIG_PATH, "w") as f:
        json.dump(cfg, f, indent=2)



def _first_run_setup() -> dict:
    """Interactive first-run: authenticate with Dyson cloud and collect device info."""
    from libdyson.cloud import DysonAccount
    from libdyson.exceptions import (
        DysonNetworkError, DysonServerError, DysonInvalidAccountStatus,
        DysonLoginFailure, DysonOTPTooFrequently, DysonInvalidAuth,
    )

    print("\n--- First-run Dyson setup ---")
    email = input("Dyson account email: ").strip()
    region = input("Country code (e.g. US, GB, SG): ").strip().upper()

    account = DysonAccount()

    print("Sending OTP to your email…")
    try:
        verify_fn = account.login_email_otp(email, region)
    except DysonNetworkError:
        raise RuntimeError("Network error reaching Dyson API — check your internet connection.")
    except DysonServerError:
        raise RuntimeError("Dyson server returned an error — try again later.")
    except DysonInvalidAccountStatus as e:
        raise RuntimeError(
            f"Dyson account status is not ACTIVE (got: {e}). "
            "Make sure your account is fully verified in the Dyson app."
        )
    except DysonOTPTooFrequently:
        raise RuntimeError("OTP requested too frequently — wait a minute and try again.")
    except DysonInvalidAuth:
        raise RuntimeError(
            "Dyson API rejected the request (401/403). This usually means the server is "
            "rate-limiting your IP after too many recent auth attempts. "
            "Wait 15–30 minutes and try again."
        )
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"Dyson API returned an empty or non-JSON response (parse error: {e}). "
            "This is usually IP-based rate limiting — wait 15–30 minutes and try again."
        )

    otp = input("OTP from your email: ").strip()
    password = getpass.getpass("Dyson account password: ")
    try:
        verify_fn(otp, password)
    except (DysonLoginFailure, DysonInvalidAuth):
        raise RuntimeError("Login failed — wrong OTP or password.")

    devices = account.devices()
    if not devices:
        raise RuntimeError("No Dyson devices found on this account.")

    if len(devices) == 1:
        device = devices[0]
    else:
        print("\nAvailable devices:")
        for i, d in enumerate(devices):
            print(f"  [{i}] {d.name} ({d.product_type})")
        idx = int(input("Select device index: ").strip())
        device = devices[idx]

    print(f"\nSelected: {device.name} (type {device.product_type})")

    # Store sensitive data in the encrypted vault.
    credentials.set("dyson_credential", device.credential)
    credentials.set("dyson_auth_info", json.dumps(account.auth_info))

    cfg = {
        "serial": device.serial,
        "product_type": device.product_type,
        "name": device.name,
    }
    _save_config(cfg)
    print(f"Config saved to {CONFIG_PATH} (credentials stored in encrypted vault)\n")
    return cfg


def _resolve_ip(serial: str) -> str:
    """Resolve the device's IP from its serial number via mDNS .local hostname.

    Dyson devices advertise their serial number as their mDNS hostname
    (e.g. AB1-US-XYZ1234A → ab1-us-xyz1234a.local).
    """
    hostname = serial.lower() + '.local'
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        raise RuntimeError(
            f"Could not resolve {hostname} on the local network. "
            "Make sure the device is connected to the same WiFi as this computer."
        )


def _make_device(serial: str, credential: str, product_type: str):
    """Instantiate the right libdyson device class for the given product type.

    Uses libdyson's get_device() for all registered types. For unregistered
    types (e.g. 527K), falls back to the closest known class by prefix so that
    MQTT topics always use the real product_type string.

    Note: libdyson-neon unified Formaldehyde variants into the base classes
    (DysonPureCoolFormaldehyde → DysonPureCool, etc.).
    """
    from libdyson import (
        get_device,
        DysonPureHotCool, DysonPureHotCoolLink,
        DysonPureCool, DysonPureCoolLink,
        DysonPurifierHumidifyCool,
    )

    device = get_device(serial, credential, product_type)
    if device is not None:
        return device

    # Unregistered product type — pick the closest class by prefix.
    # Always pass the real product_type so MQTT topics are correct.
    prefix_map = [
        ('527', DysonPureHotCool),
        ('455', DysonPureHotCoolLink),
        ('438E', DysonPureCool),       # Formaldehyde variant
        ('438', DysonPureCool),
        ('520', DysonPureCool),
        ('475', DysonPureCoolLink),
        ('469', DysonPureCoolLink),
        ('358E', DysonPurifierHumidifyCool),  # Formaldehyde humidify variant
        ('358', DysonPurifierHumidifyCool),
    ]
    for prefix, cls in prefix_map:
        if product_type.startswith(prefix):
            return cls(serial, credential, product_type)

    raise RuntimeError(
        f"Unsupported Dyson product type '{product_type}'. "
        "This device may not be compatible with libdyson."
    )


class DysonController:
    def __init__(self):
        cfg = _load_config()
        if cfg is None:
            cfg = _first_run_setup()

        credential = credentials.get("dyson_credential")
        if credential is None:
            raise RuntimeError(
                "Dyson credential not found in vault. "
                "Delete config.json and re-run to redo first-time setup."
            )

        self._device = _make_device(cfg["serial"], credential, cfg["product_type"])

        print("Locating device on local network…")
        ip = _resolve_ip(cfg["serial"])
        print(f"Found at {ip}")
        self._device.connect(ip)
        # Allow a moment for initial state to arrive
        time.sleep(2)

    def _dev(self):
        return self._device

    @property
    def supports_heating(self) -> bool:
        return hasattr(self._device, 'enable_heat_mode')

    # ------------------------------------------------------------------ #
    # Power                                                                #
    # ------------------------------------------------------------------ #

    def turn_on(self) -> str:
        self._dev().turn_on()
        return "Device turned on."

    def turn_off(self) -> str:
        self._dev().turn_off()
        return "Device turned off."

    # ------------------------------------------------------------------ #
    # Fan speed                                                            #
    # ------------------------------------------------------------------ #

    def set_fan_speed(self, speed: int) -> str:
        if not 1 <= speed <= 10:
            return f"Invalid speed {speed}. Must be 1–10."
        self._dev().set_speed(speed)
        return f"Fan speed set to {speed}."

    # ------------------------------------------------------------------ #
    # Modes                                                                #
    # ------------------------------------------------------------------ #

    def set_auto_mode(self, enabled: bool) -> str:
        if enabled:
            self._dev().enable_auto_mode()
        else:
            self._dev().disable_auto_mode()
        return f"Auto mode {'enabled' if enabled else 'disabled'}."

    def set_heat_mode(self, heating: bool) -> str:
        if not self.supports_heating:
            return "This device does not support heating."
        if heating:
            self._dev().enable_heat_mode()
        else:
            self._dev().disable_heat_mode()
        return f"Heat mode {'enabled' if heating else 'disabled'}."

    def set_target_temperature(self, celsius: float) -> str:
        if not self.supports_heating:
            return "This device does not support target temperature."
        kelvin = celsius + CELSIUS_TO_KELVIN
        if not HEAT_TARGET_MIN_K <= kelvin <= HEAT_TARGET_MAX_K:
            min_c = round(HEAT_TARGET_MIN_K - CELSIUS_TO_KELVIN, 1)
            max_c = round(HEAT_TARGET_MAX_K - CELSIUS_TO_KELVIN, 1)
            return f"Temperature {celsius}°C is out of range ({min_c}–{max_c}°C)."
        self._dev().set_heat_target(kelvin)
        return f"Target temperature set to {celsius}°C."

    def set_oscillation(self, enabled: bool) -> str:
        d = self._dev()
        if enabled:
            angle_low = d.oscillation_angle_low
            angle_high = d.oscillation_angle_high
            # When both angles are equal the fan is in point mode (not sweeping).
            # Use a wide default sweep so "enable oscillation" actually rotates.
            if angle_low == angle_high:
                angle_low, angle_high = 135, 225
            d.enable_oscillation(angle_low, angle_high)
        else:
            d.disable_oscillation()
        return f"Oscillation {'enabled' if enabled else 'disabled'}."

    def set_night_mode(self, enabled: bool) -> str:
        if enabled:
            self._dev().enable_night_mode()
        else:
            self._dev().disable_night_mode()
        return f"Night mode {'enabled' if enabled else 'disabled'}."

    # ------------------------------------------------------------------ #
    # Status                                                               #
    # ------------------------------------------------------------------ #

    def get_status(self) -> dict:
        d = self._dev()
        status = {}

        def _get(attr):
            try:
                val = getattr(d, attr)
                return val() if callable(val) else val
            except Exception:
                return None

        # Environmental readings (temperature in Kelvin → convert to Celsius)
        raw_temp = _get("temperature")
        status["temperature_celsius"] = (
            round(raw_temp - CELSIUS_TO_KELVIN, 1) if raw_temp else None
        )
        status["humidity_percent"] = _get("humidity")
        status["pm2_5_ug_m3"] = _get("particulate_matter_2_5")
        status["pm10_ug_m3"] = _get("particulate_matter_10")
        status["voc"] = _get("volatile_organic_compounds")

        # Current settings
        status["is_on"] = _get("is_on")
        status["speed"] = _get("speed")
        status["auto_mode"] = _get("auto_mode")
        status["oscillation"] = _get("oscillation")
        status["night_mode"] = _get("night_mode")

        # Heating (only on hot+cool models)
        if self.supports_heating:
            status["heat_mode_on"] = _get("heat_mode_is_on")
            status["currently_heating"] = _get("heat_status_is_on")
            raw_target = _get("heat_target")
            status["target_temperature_celsius"] = (
                round(raw_target - CELSIUS_TO_KELVIN, 1) if raw_target else None
            )

        return status

    def disconnect(self):
        try:
            self._device.disconnect()
        except Exception:
            pass

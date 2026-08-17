"""Climate platform cho điều hòa hồng ngoại Hunonic (irchildv2 qua hub irwifiv2).

Protocol (reverse-engineered, đã kiểm chứng bằng MQTT sniffer):

    Topic điều khiển : topicsub CỦA HUB (các remote con dùng chung topic hub)
    Payload (AES-CBC nhị phân thô, key/iv của device):
        {"irwifiv2":1,"type":1,"brand":106,"power":1,"temp":30,
         "mode":3,"fan":2,"act":0,"u":123456,"swingv":15,"swingh":13}
    State về trên topicpub (= topicsub + "/ok"): payload y hệt + "result":1

Điểm mấu chốt: IR là một chiều nên hub PHẢI phát lại TOÀN BỘ frame mỗi lần —
không có khái niệm gửi delta. Vì vậy mọi lệnh đều build từ state hiện tại rồi
ghi đè đúng field cần đổi.

Bảng mã (mode/fan/swing) KHÔNG hardcode: đọc động từ `device["remote"]` do
cloud trả về, nên remote hãng khác vẫn chạy đúng.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from homeassistant.components.climate import (
    ClimateEntity,
    ClimateEntityFeature,
    HVACMode,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import ATTR_TEMPERATURE, UnitOfTemperature
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, IR_CATEGORY_AC, IR_CHILD_TYPES
from .coordinator import HunonicCoordinator
from .entity_setup import setup_entities

_LOGGER = logging.getLogger(__name__)

# Map mã mode của Hunonic -> HVACMode của Home Assistant.
# Mã lấy từ remote capability: auto=0, dry=2, cool=3, heat=4, fan=6.
HUNONIC_MODE_TO_HVAC: dict[str, HVACMode] = {
    "auto": HVACMode.AUTO,
    "cool": HVACMode.COOL,
    "dry": HVACMode.DRY,
    "heat": HVACMode.HEAT,
    "fan": HVACMode.FAN_ONLY,
}

# Nhãn tốc độ quạt hiển thị trong HA (giữ nguyên tên từ cloud cho khỏi lệch mã)
FAN_LABELS: dict[str, str] = {
    "min": "Rất nhẹ",
    "low": "Nhẹ",
    "med": "Vừa",
    "high": "Mạnh",
    "max": "Rất mạnh",
    "auto": "Tự động",
}

SWING_LABELS: dict[str, str] = {
    "auto": "Tự động",
    "highest": "Cao nhất",
    "high": "Cao",
    "middle": "Giữa",
    "low": "Thấp",
    "lowest": "Thấp nhất",
    "left_max": "Trái hết",
    "left": "Trái",
    "right": "Phải",
    "right_max": "Phải hết",
}


def _parse_remote_caps(device: dict[str, Any]) -> dict[str, Any]:
    """Đọc bảng năng lực từ `device["remote"]`.

    Mỗi phần tử có dạng {"key_name": "mode", "key_value": "[{\"name\":..,\"code\":..}]"}.
    Trả về dict: {"temp_min": int, "temp_max": int, "mode": {name: code}, ...}
    """
    caps: dict[str, Any] = {
        "temp_min": 16,
        "temp_max": 30,
        "mode": {},
        "fan": {},
        "swingv": {},
        "swingh": {},
    }

    for item in device.get("remote") or []:
        name = str(item.get("key_name", ""))
        raw = item.get("key_value")
        if raw is None:
            continue

        if name in ("temp_min", "temp_max"):
            try:
                caps[name] = int(raw)
            except (TypeError, ValueError):
                _LOGGER.debug("Bỏ qua %s không hợp lệ: %r", name, raw)
            continue

        if name in ("mode", "fan", "swingv", "swingh"):
            try:
                entries = json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                _LOGGER.debug("Bỏ qua bảng %s không parse được: %r", name, raw)
                continue
            for entry in entries:
                try:
                    caps[name][str(entry["name"])] = int(entry["code"])
                except (KeyError, TypeError, ValueError):
                    continue

    return caps


def _hub_root_type(device: dict[str, Any]) -> str:
    """Lấy root_type của HUB (khóa đầu tiên trong payload), vd 'irwifiv2'.

    Nguồn: meta `irchild_root_id` = 'HUN<serial>irwifiv2N1'.
    """
    meta = device.get("irchild_root_id") or {}
    hub_id = str(meta.get("value", ""))
    match = re.search(r"HUN\d+([A-Za-z0-9]+?)N\d+$", hub_id)
    return match.group(1) if match else "irwifiv2"


def _owner_id(device: dict[str, Any]) -> int:
    """Lấy `u` (id chủ nhà) từ topic 'u/<ownerId>/<SERIAL>.../<ts>'."""
    topic = str(device.get("topicsub", ""))
    parts = topic.split("/")
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return 0


def _initial_state(device: dict[str, Any]) -> dict[str, Any]:
    """State ban đầu từ field `value` (REST) — JSON dạng chuỗi, có thể null."""
    raw = device.get("value")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw) if isinstance(raw, str) else raw
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _is_ir_ac(device: dict[str, Any]) -> bool:
    """Remote con thuộc hub IR và là điều hòa (category 1)?

    TV (category 2) dùng mã IR raw từng nút -> cần platform `remote` riêng.
    """
    if str(device.get("root_type", "")) not in IR_CHILD_TYPES:
        return False
    return str((device.get("category") or {}).get("id", "")) == IR_CATEGORY_AC


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Tạo entity climate cho mỗi remote điều hòa IR (tự thêm remote mới sau này)."""
    def _build(coordinator: HunonicCoordinator, device: dict[str, Any]):
        if _is_ir_ac(device):
            return [HunonicIRClimate(coordinator, device)]
        return []

    setup_entities(hass, entry, async_add_entities, _build)


class HunonicIRClimate(CoordinatorEntity[HunonicCoordinator], ClimateEntity):
    """Điều hòa điều khiển qua hub IR Hunonic."""

    _attr_has_entity_name = False
    _attr_temperature_unit = UnitOfTemperature.CELSIUS
    _attr_target_temperature_step = 1
    _enable_turn_on_off_backwards_compatibility = False

    def __init__(self, coordinator: HunonicCoordinator, device: dict[str, Any]) -> None:
        super().__init__(coordinator)
        self._device_id = str(device.get("id", ""))
        self._root_id = str(device.get("root_id", ""))
        self._caps = _parse_remote_caps(device)
        self._hub_key = _hub_root_type(device)
        self._owner = _owner_id(device)
        self._brand = int(device.get("root_extra") or 0)
        self._channel = int(device.get("index_in_root") or 1)
        self._home_id = str(device.get("home_id", ""))
        # State cục bộ: hợp nhất từ REST `value` + optimistic sau mỗi lệnh
        self._state: dict[str, Any] = _initial_state(device)

        self._attr_unique_id = f"hunonic_ir_climate_{self._device_id}"
        self._attr_name = str(device.get("name", "Điều hòa"))
        self._attr_min_temp = self._caps["temp_min"]
        self._attr_max_temp = self._caps["temp_max"]

        # HVAC modes: OFF + các mode remote hỗ trợ
        modes: list[HVACMode] = [HVACMode.OFF]
        for cap_name in self._caps["mode"]:
            hvac = HUNONIC_MODE_TO_HVAC.get(cap_name)
            if hvac and hvac not in modes:
                modes.append(hvac)
        self._attr_hvac_modes = modes

        # Fan / swing modes
        self._attr_fan_modes = [
            FAN_LABELS.get(n, n) for n in self._caps["fan"]
        ]
        self._attr_swing_modes = [
            SWING_LABELS.get(n, n) for n in self._caps["swingv"]
        ]
        self._attr_swing_horizontal_modes = [
            SWING_LABELS.get(n, n) for n in self._caps["swingh"]
        ]

        # TURN_ON/TURN_OFF có từ HA 2024.2, SWING_HORIZONTAL_MODE từ 2024.12 —
        # hacs.json còn cho phép 2023.9 nên lấy bằng getattr: bản HA cũ chỉ thiếu
        # đúng tính năng đó thay vì hỏng cả platform.
        features = ClimateEntityFeature.TARGET_TEMPERATURE
        for flag in ("TURN_ON", "TURN_OFF"):
            features |= getattr(ClimateEntityFeature, flag, 0)
        if self._attr_fan_modes:
            features |= ClimateEntityFeature.FAN_MODE
        if self._attr_swing_modes:
            features |= ClimateEntityFeature.SWING_MODE
        if self._attr_swing_horizontal_modes:
            features |= getattr(ClimateEntityFeature, "SWING_HORIZONTAL_MODE", 0)
        self._attr_supported_features = features

    # ── Helpers ──────────────────────────────────────────────────────────────

    @property
    def _device(self) -> dict[str, Any]:
        """Device dict mới nhất từ coordinator (fallback rỗng nếu bị gỡ)."""
        return self.coordinator.get_device_raw(self._device_id) or {}

    def _merged_state(self) -> dict[str, Any]:
        """State hiện tại: REST value < state MQTT < optimistic cục bộ."""
        merged = _initial_state(self._device)
        merged.update(self.coordinator.get_device_state(self._root_id) or {})
        merged.update(self._state)
        return merged

    @staticmethod
    def _code_to_label(codes: dict[str, int], value: Any, labels: dict[str, str]) -> str | None:
        """Đổi mã số -> nhãn hiển thị."""
        for name, code in codes.items():
            if code == value:
                return labels.get(name, name)
        return None

    @staticmethod
    def _label_to_code(codes: dict[str, int], label: str, labels: dict[str, str]) -> int | None:
        """Đổi nhãn hiển thị -> mã số."""
        for name, code in codes.items():
            if labels.get(name, name) == label or name == label:
                return code
        return None

    async def _send(self, **overrides: Any) -> None:
        """Build FULL payload từ state hiện tại rồi publish.

        Bắt buộc gửi đủ mọi field: hub phát lại toàn bộ frame IR mỗi lần, thiếu
        field nào là điều hòa nhận sai lệnh đó.
        """
        state = self._merged_state()
        payload: dict[str, Any] = {
            self._hub_key: self._channel,
            "type": int(IR_CATEGORY_AC),
            "brand": self._brand,
            "power": int(state.get("power", 0)),
            "temp": int(state.get("temp", self._caps["temp_min"])),
            "mode": int(state.get("mode", 0)),
            "fan": int(state.get("fan", 0)),
            "act": 0,
            "u": self._owner,
            "swingv": int(state.get("swingv", 0)),
            "swingh": int(state.get("swingh", 0)),
        }
        payload.update(overrides)

        # Lưu optimistic trước khi gửi để UI phản hồi tức thì
        self._state.update(
            {k: v for k, v in payload.items() if k not in (self._hub_key, "act", "u", "type")}
        )
        self.async_write_ha_state()

        await self.coordinator.async_control_device(self._device, payload)

    # ── Trạng thái ───────────────────────────────────────────────────────────

    @property
    def available(self) -> bool:
        return self.coordinator.is_device_online(self._device_id)

    @property
    def hvac_mode(self) -> HVACMode:
        state = self._merged_state()
        if int(state.get("power", 0)) == 0:
            return HVACMode.OFF
        mode_code = state.get("mode")
        for name, code in self._caps["mode"].items():
            if code == mode_code:
                return HUNONIC_MODE_TO_HVAC.get(name, HVACMode.AUTO)
        return HVACMode.AUTO

    @property
    def target_temperature(self) -> float | None:
        value = self._merged_state().get("temp")
        return float(value) if value is not None else None

    @property
    def fan_mode(self) -> str | None:
        return self._code_to_label(
            self._caps["fan"], self._merged_state().get("fan"), FAN_LABELS
        )

    @property
    def swing_mode(self) -> str | None:
        return self._code_to_label(
            self._caps["swingv"], self._merged_state().get("swingv"), SWING_LABELS
        )

    @property
    def swing_horizontal_mode(self) -> str | None:
        return self._code_to_label(
            self._caps["swingh"], self._merged_state().get("swingh"), SWING_LABELS
        )

    @property
    def device_info(self) -> DeviceInfo:
        device = self._device
        info = DeviceInfo(
            identifiers={(DOMAIN, self._root_id)},
            name=self._attr_name,
            manufacturer="Hunonic",
            model=f"IR Remote — {(device.get('brand') or {}).get('name_en', 'AC')}",
        )
        if self._home_id:  # gom thiết bị dưới "trạm trung chuyển" của nhà
            info["via_device"] = (DOMAIN, f"home_{self._home_id}")
        return info

    # ── Lệnh ─────────────────────────────────────────────────────────────────

    async def async_set_hvac_mode(self, hvac_mode: HVACMode) -> None:
        if hvac_mode == HVACMode.OFF:
            await self._send(power=0)
            return

        # Tìm mã Hunonic tương ứng với HVACMode
        target_code: int | None = None
        for name, code in self._caps["mode"].items():
            if HUNONIC_MODE_TO_HVAC.get(name) == hvac_mode:
                target_code = code
                break
        if target_code is None:
            _LOGGER.warning("Remote không hỗ trợ chế độ %s", hvac_mode)
            return

        # Đổi mode luôn kèm bật máy — người dùng chọn Cool là muốn nó chạy
        await self._send(power=1, mode=target_code)

    async def async_set_temperature(self, **kwargs: Any) -> None:
        temperature = kwargs.get(ATTR_TEMPERATURE)
        if temperature is None:
            return
        temp = int(round(temperature))
        temp = max(self._caps["temp_min"], min(self._caps["temp_max"], temp))
        await self._send(temp=temp)

    async def async_set_fan_mode(self, fan_mode: str) -> None:
        code = self._label_to_code(self._caps["fan"], fan_mode, FAN_LABELS)
        if code is None:
            _LOGGER.warning("Tốc độ quạt không hợp lệ: %s", fan_mode)
            return
        await self._send(fan=code)

    async def async_set_swing_mode(self, swing_mode: str) -> None:
        code = self._label_to_code(self._caps["swingv"], swing_mode, SWING_LABELS)
        if code is None:
            _LOGGER.warning("Hướng gió dọc không hợp lệ: %s", swing_mode)
            return
        await self._send(swingv=code)

    async def async_set_swing_horizontal_mode(self, swing_horizontal_mode: str) -> None:
        code = self._label_to_code(
            self._caps["swingh"], swing_horizontal_mode, SWING_LABELS
        )
        if code is None:
            _LOGGER.warning("Hướng gió ngang không hợp lệ: %s", swing_horizontal_mode)
            return
        await self._send(swingh=code)

    async def async_turn_on(self) -> None:
        await self._send(power=1)

    async def async_turn_off(self) -> None:
        await self._send(power=0)

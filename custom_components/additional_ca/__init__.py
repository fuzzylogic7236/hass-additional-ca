"""Add pinned CAs to the shared, verified HTTP/1.1 context for this process."""

from __future__ import annotations

import logging

import probatio as vol
from homeassistant.core import HomeAssistant
from homeassistant.helpers.typing import ConfigType
from homeassistant.util.ssl import get_default_context

from .trust import install, validate_options

DOMAIN = "additional_ca"
_LOGGER = logging.getLogger(__name__)


def _validate(value):
    try:
        validate_options(value)
    except ValueError as exc:
        raise vol.Invalid(str(exc)) from exc
    return value


CONFIG_SCHEMA = vol.Schema({vol.Required(DOMAIN): _validate}, extra=vol.ALLOW_EXTRA)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Read only explicitly configured files. Restart Core to remove a CA."""
    try:
        await hass.async_add_executor_job(
            install, get_default_context(), hass.config.path(DOMAIN), config[DOMAIN]
        )
    except (OSError, ValueError, RuntimeError) as exc:
        _LOGGER.error("Could not load pinned roots: %s", exc)
        return False
    _LOGGER.info("Loaded %d pinned root(s) into the shared HTTPS client", len(config[DOMAIN]))
    return True

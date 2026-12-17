# SPDX-License-Identifier: GPL-3.0-or-later
"""Keso Home Assistant Bridge: configuration, diagnostics and maintenance
for Home Assistant (HAOS and standalone) driven over HTTP by Keso."""

from __future__ import annotations

__version__ = "0.1.0"

from .config_files import (  # noqa: E402
    BACKUPS_DIRNAME,
    MAX_BACKUPS,
    MAX_CONFIG_WRITE_BYTES,
    READABLE_EXTENSIONS,
    READONLY_EXTENSIONS,
    WRITABLE_EXTENSIONS,
    ConfigFileManager,
    ConfigFiles,
)
from .ha_client import (  # noqa: E402
    DEFAULT_HA_URL,
    DEFAULT_SUPERVISOR_URL,
    DEFAULT_TIMEOUT_S,
    MAX_RESPONSE_BYTES,
    HAClient,
    HomeAssistantClient,
)
from .operations import (  # noqa: E402
    MAX_LOG_RETURN_BYTES,
    OPERATIONS,
    SELF_ADDON_SLUGS,
    HAOperations,
    build_operations,
)
from .server import (  # noqa: E402
    DEFAULT_NETWORKS,
    MAX_REQUEST_BYTES,
    MIN_TOKEN_LENGTH,
    Bridge,
    BridgeConfig,
    BridgeError,
    ThreadingHTTPServer,
    client_allowed,
    parse_networks,
    validate_config,
    validate_identifier,
)
from .spec import (  # noqa: E402
    API_PREFIX,
    OPENAPI_PATH,
    ROUTES,
    Param,
    Route,
    match_route,
    openapi_document,
)

__all__ = (
    "API_PREFIX",
    "BACKUPS_DIRNAME",
    "Bridge",
    "BridgeConfig",
    "BridgeError",
    "ConfigFileManager",
    "ConfigFiles",
    "DEFAULT_HA_URL",
    "DEFAULT_NETWORKS",
    "DEFAULT_SUPERVISOR_URL",
    "DEFAULT_TIMEOUT_S",
    "HAClient",
    "HAOperations",
    "HomeAssistantClient",
    "MAX_BACKUPS",
    "MAX_CONFIG_WRITE_BYTES",
    "MAX_LOG_RETURN_BYTES",
    "MAX_REQUEST_BYTES",
    "MAX_RESPONSE_BYTES",
    "MIN_TOKEN_LENGTH",
    "OPENAPI_PATH",
    "OPERATIONS",
    "Param",
    "READABLE_EXTENSIONS",
    "READONLY_EXTENSIONS",
    "ROUTES",
    "Route",
    "SELF_ADDON_SLUGS",
    "ThreadingHTTPServer",
    "WRITABLE_EXTENSIONS",
    "__version__",
    "build_operations",
    "client_allowed",
    "match_route",
    "openapi_document",
    "parse_networks",
    "validate_config",
    "validate_identifier",
)

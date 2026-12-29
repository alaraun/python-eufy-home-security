"""The eufy cloud (eufy_mega backend): login, device list, cipher keys, push registration."""

from __future__ import annotations

from typing import TYPE_CHECKING

from .._lazy import lazy_exports

if TYPE_CHECKING:
    from .api import CipherKeys, EufyCloudApi
    from .const import CIPHER_ID_P2P, CloudCode, cluster_host
    from .models import (
        CipherRecord,
        CloudDevice,
        CloudFace,
        CloudHouse,
        CloudInvite,
        DeviceListScopes,
        LoginCountry,
        PendingInvites,
        RsaKeyCheck,
    )

__all__ = [
    "CIPHER_ID_P2P",
    "CipherKeys",
    "CipherRecord",
    "CloudCode",
    "CloudDevice",
    "CloudFace",
    "CloudHouse",
    "CloudInvite",
    "DeviceListScopes",
    "EufyCloudApi",
    "LoginCountry",
    "PendingInvites",
    "RsaKeyCheck",
    "cluster_host",
]

__getattr__, __dir__ = lazy_exports(
    __name__,
    globals(),
    {
        **dict.fromkeys(("CipherKeys", "EufyCloudApi"), "api"),
        **dict.fromkeys(("CIPHER_ID_P2P", "CloudCode", "cluster_host"), "const"),
        **dict.fromkeys(
            (
                "CipherRecord",
                "CloudDevice",
                "CloudFace",
                "CloudHouse",
                "CloudInvite",
                "DeviceListScopes",
                "LoginCountry",
                "PendingInvites",
                "RsaKeyCheck",
            ),
            "models",
        ),
    },
)

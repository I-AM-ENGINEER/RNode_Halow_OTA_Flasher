#!/usr/bin/env python3
"""
Low-level Ethernet transport for HGIC OTA.

This module is responsible for scapy send/sniff and interface helpers.
"""

from __future__ import annotations

import errno
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from scapy.all import Ether, Raw, conf, get_if_hwaddr, get_if_list, sendp, sniff  # type: ignore

from .hgic_ota import ETH_P_OTA
from .hgic_ota import parse_mac


class RawEthernetAccessError(RuntimeError):
    pass


_RAW_ETHERNET_ACCESS_MESSAGE = (
    "No access to raw Ethernet.\n\n"
    "This protocol uses a non-standard Ethernet frame format. "
    "Run the application with sudo to detect devices."
)


def raw_ethernet_access_message() -> str:
    return _RAW_ETHERNET_ACCESS_MESSAGE


WINDOWS_NPCAP_URL = "https://npcap.com/#download"

_WINDOWS_NPCAP_MISSING_MESSAGE = (
    "Npcap is required on Windows.\n\n"
    "Scapy on Windows needs Npcap to send and receive these Ethernet frames.\n"
    "Download and install Npcap:\n"
    f"{WINDOWS_NPCAP_URL}"
)


def windows_npcap_missing() -> bool:
    if not sys.platform.startswith("win"):
        return False
    try:
        return not bool(getattr(conf, "use_pcap", False))
    except Exception:
        return True


def windows_npcap_missing_message() -> str:
    return _WINDOWS_NPCAP_MISSING_MESSAGE


def _raw_ethernet_access_error(exc: BaseException) -> Optional[RawEthernetAccessError]:
    if isinstance(exc, RawEthernetAccessError):
        return exc
    if isinstance(exc, PermissionError):
        return RawEthernetAccessError(_RAW_ETHERNET_ACCESS_MESSAGE)
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (errno.EPERM, errno.EACCES):
        return RawEthernetAccessError(_RAW_ETHERNET_ACCESS_MESSAGE)
    return None


def raise_raw_ethernet_access_error(exc: BaseException) -> None:
    err = _raw_ethernet_access_error(exc)
    if err is not None:
        raise err from exc


def sendp_safe(frame, *, iface: str, verbose: bool = False) -> None:
    try:
        sendp(frame, iface=iface, verbose=verbose)
    except Exception as exc:
        raise_raw_ethernet_access_error(exc)
        if isinstance(exc, OSError) and getattr(exc, "errno", None) == errno.EMSGSIZE:
            mtu = iface_mtu(iface)
            raise RuntimeError(
                f"Frame of {len(bytes(frame))} bytes exceeds the MTU of interface "
                f"'{iface}' (mtu={mtu if mtu > 0 else 'unknown'}). The kernel refuses "
                f"raw frames larger than MTU+14. Raise the interface MTU "
                f"(ip link set dev {iface} mtu 1500) or flash over a direct link."
            ) from exc
        raise


def async_sniffer_start_safe(sniffer) -> None:
    try:
        sniffer.start()
    except Exception as exc:
        raise_raw_ethernet_access_error(exc)
        raise


def async_sniffer_stop_safe(sniffer, **kwargs):
    try:
        return sniffer.stop(**kwargs)
    except Exception as exc:
        raise_raw_ethernet_access_error(exc)
        raise


def _sniff_safe(
    *,
    iface: str,
    timeout: float,
    prn=None,
    lfilter=None,
    store: bool = False,
    promisc: bool = True,
    bpf: str | None = None,
):
    try:
        return sniff(
            iface=iface,
            timeout=timeout,
            prn=prn,
            lfilter=lfilter,
            store=store,
            promisc=promisc,
            filter=bpf,
        )
    except Exception as exc:
        raise_raw_ethernet_access_error(exc)

    try:
        return sniff(
            iface=iface,
            timeout=timeout,
            prn=prn,
            lfilter=lfilter,
            store=store,
            promisc=promisc,
        )
    except Exception as exc:
        raise_raw_ethernet_access_error(exc)
        raise


def _iface_title_windows(iface: str) -> str:
    try:
        from scapy.arch.windows import get_windows_if_list  # type: ignore
    except Exception:
        return iface

    lname = iface.lower()
    for i in get_windows_if_list():
        guid = i.get("guid")
        if not guid:
            continue
        npf = f"\\device\\npf_{guid}".lower()
        if npf == lname:
            return i.get("name") or iface
    return iface


@dataclass(frozen=True)
class IfaceInfo:
    iface_id: str
    iface_name: str
    host_mac: str


def _iface_is_up(iface: str) -> bool:
    try:
        with open(f"/sys/class/net/{iface}/flags") as f:
            return bool(int(f.read().strip(), 16) & 0x1)
    except Exception:
        return True


def iface_mtu(iface: str) -> int:
    """Interface MTU in bytes; 0 if unknown (non-Linux, hidden iface)."""
    try:
        with open(f"/sys/class/net/{iface}/mtu") as f:
            return int(f.read().strip())
    except Exception:
        return 0


_PSEUDO_IFACES = ["lo", "nflog", "nfqueue", "dbus-system", "dbus-session", "any"]

# VM/VPN ports share the physical L2 segment and duplicate devices.
_VIRTUAL_IFACE_PREFIXES = (
    "macvtap", "veth", "virbr", "vnet", "lxcbr", "docker",
    "br-", "tap", "tun", "wg", "awg",
)


def iter_ifaces() -> list[str]:
    out: list[str] = []
    for iface in get_if_list():
        lname = iface.lower()
        if "loopback" in lname or lname in _PSEUDO_IFACES:
            continue
        if lname.startswith(_VIRTUAL_IFACE_PREFIXES):
            continue
        if not _iface_is_up(iface):
            continue
        out.append(iface)
    return out


class HgicDevice:
    def __init__(self, iface: str):
        self.iface = iface
        conf.iface = iface
        self.host_mac = parse_mac(get_if_hwaddr(iface))
        self.iface_name = _iface_title_windows(iface)

    def iface_info(self) -> IfaceInfo:
        return IfaceInfo(iface_id=self.iface, iface_name=self.iface_name, host_mac=self.host_mac)

    def send(self, *, dst_mac: str, payload: bytes) -> None:
        dst = parse_mac(dst_mac)
        frame = Ether(dst=dst, src=self.host_mac, type=ETH_P_OTA) / Raw(load=payload)
        sendp_safe(frame, iface=self.iface, verbose=False)

    def send_broadcast(self, payload: bytes) -> None:
        if not _iface_is_up(self.iface):
            return
        frame = Ether(dst="ff:ff:ff:ff:ff:ff", src=self.host_mac, type=ETH_P_OTA) / Raw(load=payload)
        sendp_safe(frame, iface=self.iface, verbose=False)

    def sniff(
        self,
        *,
        timeout: float,
        prn=None,
        lfilter=None,
        store: bool = False,
    ):
        return _sniff_safe(
            iface=self.iface,
            timeout=timeout,
            prn=prn,
            lfilter=lfilter,
            store=store,
            promisc=True,
            bpf=f"ether proto 0x{ETH_P_OTA:04x}",
        )

    def send_periodic_broadcast(
        self,
        payload: bytes,
        *,
        count: int,
        period_sec: float,
        start_delay: float = 0.1,
        on_error: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        def sender():
            time.sleep(start_delay)
            for _ in range(count):
                try:
                    self.send_broadcast(payload)
                except Exception as exc:
                    if on_error is not None:
                        try:
                            on_error(exc)
                        except Exception:
                            pass
                    return
                time.sleep(period_sec)

        threading.Thread(target=sender, daemon=True).start()

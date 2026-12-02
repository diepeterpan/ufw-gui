"""
UFW-WEB - Validation and sanitization utilities
"""

import ipaddress
import re


def is_valid_ip(ip: str) -> bool:
    if not ip:
        return True
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        try:
            ipaddress.ip_network(ip, strict=False)
            return True
        except ValueError:
            return False


def is_valid_port(port: str) -> bool:
    if not port:
        return True
    # Single port (80), range (8000:8010), or comma-separated list (80,443) up to 15 ports
    if "," in port:
        items = [p.strip() for p in port.split(",")]
        if not items or len(items) > 15 or any(not re.fullmatch(r"[0-9]+", p) for p in items):
            return False
        return all(1 <= int(p) <= 65535 for p in items)
    if not re.fullmatch(r"[0-9]+(:[0-9]+)?", port):
        return False
    parts = port.split(":")
    try:
        values = [int(part) for part in parts]
    except ValueError:
        return False
    if any(value < 1 or value > 65535 for value in values):
        return False
    return len(values) != 2 or values[0] <= values[1]


def is_valid_comment(comment: str) -> bool:
    if not comment:
        return True
    if len(comment) > 255:
        return False
    return not any(ord(ch) < 32 or ord(ch) == 127 for ch in comment)


def is_valid_proto(proto: str) -> bool:
    if not proto:
        return True
    return proto.lower() in ["tcp", "udp"]


def is_valid_interface(iface: str) -> bool:
    if not iface:
        return True
    if iface.lower() == "lo":
        return False
    return bool(re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", iface))


def is_valid_username(username: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z0-9_-]+", username))


def is_valid_new_password(password: str) -> bool:
    """Bound new bcrypt passwords without changing verification of legacy users."""
    if not 12 <= len(password) <= 72:
        return False
    try:
        return len(password.encode("utf-8")) <= 72
    except UnicodeEncodeError:
        return False


def validate_args(args) -> list:
    safe_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:/ (),"
    safe_args = []
    prev_arg = None
    for arg in args:
        str_arg = str(arg)
        if prev_arg == "comment":
            if not is_valid_comment(str_arg):
                raise ValueError(
                    "Comment must be 255 characters or fewer and cannot contain control characters."
                )
            safe_args.append(str_arg)
            prev_arg = str_arg
            continue
        for ch in str_arg:
            if ch not in safe_chars:
                raise ValueError(f"Invalid characters in command argument: {arg}")
        safe_arg = "".join(safe_chars[safe_chars.index(ch)] for ch in str_arg)
        safe_args.append(safe_arg)
        prev_arg = str_arg
    return safe_args

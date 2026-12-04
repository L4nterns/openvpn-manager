from __future__ import annotations

from datetime import date
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import string
import tomllib

import pytest

from ovpn_manager import (
    APP_VERSION,
    DEFAULT_AUTH_TOKEN_SECONDS,
    DEFAULT_MAX_CLIENTS,
    DEFAULT_MSSFIX,
    DEFAULT_PROFILE_NAME,
    MGMT_PORT,
)
from ovpn_manager.domain.config_codec import (
    DATA_CIPHERS,
    build_client_config,
    build_node_readme,
    build_server_config,
    parse_applied_server_config,
    parse_status_v3,
)
from ovpn_manager.domain.errors import ConfigDriftError, PkiError, ValidationError
from ovpn_manager.domain.models import (
    Account,
    OnlineSession,
    RuntimePaths,
    ServerNetworkConfig,
    SubnetChangeStrategy,
)
from ovpn_manager.domain.password import (
    DEFAULT_ITERATIONS,
    MAX_ITERATIONS,
    MIN_ITERATIONS,
    SAFE_PASSWORD_SYMBOLS,
    generate_strong_password,
    hash_password,
    validate_password_hash_format,
    validate_password_strength,
    verify_password,
)
from ovpn_manager.domain.validation import (
    apply_subnet_migration,
    build_firewall_commands,
    compute_subnet_conflicts,
    format_bytes,
    is_rfc1918_slash24,
    parse_rfc1918_subnet,
    static_max_offset,
    validate_bind_ip,
    validate_dns_domain,
    validate_dns_servers,
    validate_expires_at,
    validate_fixed_ip,
    validate_iroutes,
    validate_network_config,
    validate_profile_name,
    validate_public_host,
    validate_push_routes,
    validate_username,
)


# --------------------------------------------------------------------------- #
# 1. Username & Profile Name Validation Boundaries
# --------------------------------------------------------------------------- #
class TestUsernameAndProfileNameValidation:
    @pytest.mark.parametrize(
        "valid_name",
        [
            "a",
            "0",
            "alice",
            "srv-app01",
            "node.01_a-b",
            "01node",
            "console",
            "com10",
            "lpt10",
            "printer",
            "a" * 64,
        ],
    )
    def test_valid_usernames_accepted(self, valid_name: str) -> None:
        assert validate_username(valid_name) == valid_name

    @pytest.mark.parametrize(
        "bad_name",
        [
            "",
            "Alice",
            "ADMIN",
            "srv-App01",
            " alice",
            "alice ",
            "al ice",
            "\talice",
            "alice\n",
            "alice\r\n",
            ".alice",
            "-alice",
            "_alice",
            "alice.",
            "a" * 65,
            "alice@corp",
            "alice/1",
            "alice\\1",
            'al"ice',
            "al'ice",
            "员工01",
        ],
    )
    def test_case_whitespace_punctuation_and_length_rejected(self, bad_name: str) -> None:
        with pytest.raises(ValidationError) as exc_info:
            validate_username(bad_name)
        assert exc_info.value.field == "username"

    @pytest.mark.parametrize(
        "reserved",
        ["default", "undef", "server", "ca", "client", "all"],
    )
    def test_openvpn_reserved_names_rejected(self, reserved: str) -> None:
        with pytest.raises(ValidationError, match="保留"):
            validate_username(reserved)

    @pytest.mark.parametrize(
        "device_name",
        [
            "con",
            "prn",
            "aux",
            "nul",
            "com1",
            "com9",
            "lpt1",
            "lpt9",
            "con.txt",
            "nul.ovpn",
            "com1.log",
            "lpt9.cfg",
        ],
    )
    def test_windows_device_names_and_stems_rejected(self, device_name: str) -> None:
        with pytest.raises(ValidationError, match="设备名"):
            validate_username(device_name)

    @pytest.mark.parametrize(
        ("raw_profile", "expected"),
        [
            (DEFAULT_PROFILE_NAME, "corp-vpn"),
            ("  shanghai-hq  ", "shanghai-hq"),
            ("上海总部_VPN-01.prod", "上海总部_VPN-01.prod"),
            ("Corp.VPN_2026-A", "Corp.VPN_2026-A"),
            ("研发内网", "研发内网"),
            ("server01", "server01"),
            ("com10", "com10"),
            ("中" * 48, "中" * 48),
        ],
    )
    def test_validate_profile_name_supports_cjk_alnum_and_separators(
        self, raw_profile: str, expected: str
    ) -> None:
        assert validate_profile_name(raw_profile) == expected

    @pytest.mark.parametrize(
        "bad_profile",
        [
            "",
            "   ",
            "server",
            "SERVER",
            "Server",
            "con",
            "PRN",
            "aux",
            "nul",
            "com1",
            "lpt9",
            "con.ovpn",
            "nul.txt",
            "corp.",
            ".corp",
            "-corp",
            "_corp",
            "a" * 49,
            "shanghai hq",
            "corp/vpn",
            "corp\\vpn",
            "corp:vpn",
            "corp*vpn",
            'corp"vpn',
        ],
    )
    def test_validate_profile_name_rejects_server_devices_trailing_dot_and_special_chars(
        self, bad_profile: str
    ) -> None:
        with pytest.raises(ValidationError) as exc_info:
            validate_profile_name(bad_profile)
        assert exc_info.value.field == "profile_name"


# --------------------------------------------------------------------------- #
# 2. Password Strength, Generator & PBKDF2 Hash Format
# --------------------------------------------------------------------------- #
class TestPasswordAndHash:
    def test_password_strength_utf8_byte_boundaries(self) -> None:
        with pytest.raises(ValidationError):
            validate_password_strength("Abcdef1234!")
        with pytest.raises(ValidationError):
            validate_password_strength("甲乙丙")

        validate_password_strength("Abcdef1234!@")
        validate_password_strength("甲乙丙丁")

        validate_password_strength("A" * 1024)
        with pytest.raises(ValidationError):
            validate_password_strength("A" * 1025)

    @pytest.mark.parametrize(
        "ctrl_pw",
        [
            "ValidPass123!\n",
            "ValidPass123!\r",
            "Valid\tPass123!",
            "Valid\x00Pass123!",
            "Valid\x1fPass123!",
            "Valid\x7fPass123!",
            "Valid\x80Pass123!",
            "Valid\x9fPass123!",
            "Valid\u2028Pass123!",
            "Valid\u2029Pass123!",
            "Valid\ud800Pass123!",
        ],
    )
    def test_password_rejects_control_and_surrogate_chars(self, ctrl_pw: str) -> None:
        with pytest.raises(ValidationError):
            validate_password_strength(ctrl_pw)

    def test_generate_strong_password_properties_and_bounds(self) -> None:
        for length in (12, 20, 64, 128):
            pw = generate_strong_password(length)
            assert len(pw) == length
            validate_password_strength(pw)
            assert any(c in string.ascii_lowercase for c in pw)
            assert any(c in string.ascii_uppercase for c in pw)
            assert any(c in string.digits for c in pw)
            assert any(c in SAFE_PASSWORD_SYMBOLS for c in pw)

        for bad_len in (0, 11, 129, True, False):
            with pytest.raises(ValidationError):
                generate_strong_password(bad_len)  # type: ignore[arg-type]

    def test_pbkdf2_hash_and_verify_roundtrip(self) -> None:
        pw = "Correct-Horse-Battery-99!"
        stored = hash_password(pw, iterations=MIN_ITERATIONS)
        validate_password_hash_format(stored)
        assert stored.startswith(f"pbkdf2_sha256${MIN_ITERATIONS}$")
        assert verify_password(pw, stored) is True
        assert verify_password("Wrong-Horse-Battery-99!", stored) is False
        assert verify_password("", stored) is False
        assert verify_password("ValidPass123!\n", stored) is False
        assert verify_password("A" * 1025, stored) is False

    @pytest.mark.parametrize(
        "bad_hash",
        [
            "",
            f" pbkdf2_sha256${DEFAULT_ITERATIONS}${'aa' * 16}${'bb' * 32}",
            f"pbkdf2_sha256${DEFAULT_ITERATIONS}${'aa' * 16}${'bb' * 32} ",
            f"sha256${DEFAULT_ITERATIONS}${'aa' * 16}${'bb' * 32}",
            f"pbkdf2_sha256${DEFAULT_ITERATIONS}${'aa' * 16}",
            f"pbkdf2_sha256$0600000${'aa' * 16}${'bb' * 32}",
            f"pbkdf2_sha256${MIN_ITERATIONS - 1}${'aa' * 16}${'bb' * 32}",
            f"pbkdf2_sha256${MAX_ITERATIONS + 1}${'aa' * 16}${'bb' * 32}",
            f"pbkdf2_sha256$-600000${'aa' * 16}${'bb' * 32}",
            f"pbkdf2_sha256$abc${'aa' * 16}${'bb' * 32}",
            f"pbkdf2_sha256${MIN_ITERATIONS}${'aa' * 15}${'bb' * 32}",
            f"pbkdf2_sha256${MIN_ITERATIONS}${'aa' * 65}${'bb' * 32}",
            f"pbkdf2_sha256${MIN_ITERATIONS}${'a' * 33}${'bb' * 32}",
            f"pbkdf2_sha256${MIN_ITERATIONS}${'zz' * 16}${'bb' * 32}",
            f"pbkdf2_sha256${MIN_ITERATIONS}${'aa' * 16}${'bb' * 31}",
            f"pbkdf2_sha256${MIN_ITERATIONS}${'aa' * 16}${'bb' * 33}",
            f"pbkdf2_sha256${MIN_ITERATIONS}${'aa' * 16}${'gg' * 32}",
        ],
    )
    def test_invalid_hash_format_rejected_and_verify_fails_closed(self, bad_hash: str) -> None:
        with pytest.raises(ValidationError):
            validate_password_hash_format(bad_hash)

    def test_verify_password_returns_false_on_corrupted_hash(self) -> None:
        assert verify_password("ValidPassword123!", "sha256$600000$aa$bb") is False


# --------------------------------------------------------------------------- #
# 3. /16 ~ /24 Subnet Partitioning, Cross-Mask Migration & Policy Validators
# --------------------------------------------------------------------------- #
class TestSubnetPartitioningAndPolicyValidation:
    @pytest.mark.parametrize(
        ("raw", "expected", "is_s24"),
        [
            ("10.8.0.0/24", IPv4Network("10.8.0.0/24"), True),
            ("10.8.0.0", IPv4Network("10.8.0.0/24"), True),
            ("10.8.0.0/23", IPv4Network("10.8.0.0/23"), False),
            ("10.8.0.0/22", IPv4Network("10.8.0.0/22"), False),
            ("10.8.0.0/16", IPv4Network("10.8.0.0/16"), False),
            ("172.16.0.0/16", IPv4Network("172.16.0.0/16"), False),
            ("172.31.252.0/22", IPv4Network("172.31.252.0/22"), False),
            ("192.168.0.0/16", IPv4Network("192.168.0.0/16"), False),
            ("192.168.50.0/24", IPv4Network("192.168.50.0/24"), True),
        ],
    )
    def test_valid_rfc1918_slash16_to_slash24(
        self, raw: str, expected: IPv4Network, is_s24: bool
    ) -> None:
        parsed = parse_rfc1918_subnet(raw)
        assert parsed == expected
        assert is_rfc1918_slash24(parsed) is is_s24

    @pytest.mark.parametrize(
        "bad_subnet",
        [
            "",
            "127.0.0.0/24",       # Loopback
            "169.254.0.0/24",     # Link-local APIPA
            "100.64.0.0/22",      # Carrier-grade NAT RFC 6598
            "198.18.0.0/24",      # Benchmarking RFC 2544
            "172.15.0.0/24",      # Below 172.16/12
            "172.32.0.0/24",      # Above 172.31.255.255
            "8.8.8.0/24",         # Public IPv4
            "10.0.0.0/15",        # Too wide (< /16)
            "10.8.0.0/25",        # Too narrow (> /24)
            "10.8.0.0/32",        # Host prefix
            "10.8.0.1/24",        # Host bits set (/24)
            "10.8.1.0/22",        # Host bits set (/22)
        ],
    )
    def test_non_rfc1918_or_out_of_range_mask_rejected(self, bad_subnet: str) -> None:
        with pytest.raises(ValidationError) as exc_info:
            parse_rfc1918_subnet(bad_subnet)
        assert exc_info.value.field == "subnet"

    @pytest.mark.parametrize(
        (
            "cidr",
            "expected_max_offset",
            "expected_static_bounds",
            "expected_dynamic_bounds",
            "expected_capacity",
        ),
        [
            (
                "10.8.0.0/24",
                99,
                ("10.8.0.2", "10.8.0.99"),
                ("10.8.0.100", "10.8.0.254"),
                253,
            ),
            (
                "10.8.0.0/23",
                127,
                ("10.8.0.2", "10.8.0.127"),
                ("10.8.0.128", "10.8.1.254"),
                509,
            ),
            (
                "10.8.0.0/22",
                255,
                ("10.8.0.2", "10.8.0.255"),
                ("10.8.1.0", "10.8.3.254"),
                1021,
            ),
            (
                "10.8.0.0/16",
                4095,
                ("10.8.0.2", "10.8.15.255"),
                ("10.8.16.0", "10.8.255.254"),
                65533,
            ),
        ],
    )
    def test_subnet_pool_bounds_across_slash24_slash23_slash22_and_slash16(
        self,
        cidr: str,
        expected_max_offset: int,
        expected_static_bounds: tuple[str, str],
        expected_dynamic_bounds: tuple[str, str],
        expected_capacity: int,
    ) -> None:
        net = IPv4Network(cidr)
        assert static_max_offset(net) == expected_max_offset

        cfg = ServerNetworkConfig(subnet=net)
        assert str(cfg.gateway_ip) == "10.8.0.1"
        assert cfg.static_range_bounds == (
            IPv4Address(expected_static_bounds[0]),
            IPv4Address(expected_static_bounds[1]),
        )
        assert cfg.dynamic_range_bounds == (
            IPv4Address(expected_dynamic_bounds[0]),
            IPv4Address(expected_dynamic_bounds[1]),
        )
        assert cfg.static_range_text == f"{expected_static_bounds[0]} – {expected_static_bounds[1]}"
        assert cfg.dynamic_range_text == f"{expected_dynamic_bounds[0]} – {expected_dynamic_bounds[1]}"
        assert cfg.total_capacity == expected_capacity

    def test_validate_fixed_ip_adapts_to_slash24_and_slash22_static_ranges(self) -> None:
        dummy_hash = f"pbkdf2_sha256${MIN_ITERATIONS}${'aa' * 16}${'bb' * 32}"
        existing_s24 = [Account("srv-db", dummy_hash, True, "10.8.0.10")]

        s24 = IPv4Network("10.8.0.0/24")
        assert validate_fixed_ip("", "alice", s24, existing_s24) == ""
        assert validate_fixed_ip("10.8.0.2", "alice", s24, existing_s24) == "10.8.0.2"
        assert validate_fixed_ip("10.8.0.99", "alice", s24, existing_s24) == "10.8.0.99"
        assert validate_fixed_ip("10.8.0.10", "srv-db", s24, existing_s24) == "10.8.0.10"

        for rejected_ip in (
            "10.8.0.0",
            "10.8.0.1",
            "10.8.0.100",
            "10.8.0.254",
            "10.8.0.255",
            "10.9.0.5",
            "10.8.0.10",
            "not-an-ip",
        ):
            with pytest.raises(ValidationError) as exc_info:
                validate_fixed_ip(rejected_ip, "alice", s24, existing_s24)
            assert exc_info.value.field == "fixed_ip"

        # Under /22, .255 is inside static range [10.8.0.2, 10.8.0.255], while 10.8.1.0 is dynamic pool start
        s22 = IPv4Network("10.8.0.0/22")
        assert validate_fixed_ip("10.8.0.255", "node-255", s22, []) == "10.8.0.255"
        with pytest.raises(ValidationError) as exc_s22:
            validate_fixed_ip("10.8.1.0", "node-dyn", s22, [])
        assert exc_s22.value.field == "fixed_ip"

        # Under /16, 10.8.15.255 (offset 4095) is max static IP, 10.8.16.0 is dynamic pool start
        s16 = IPv4Network("10.8.0.0/16")
        assert validate_fixed_ip("10.8.15.255", "node-max16", s16, []) == "10.8.15.255"
        with pytest.raises(ValidationError) as exc_s16:
            validate_fixed_ip("10.8.16.0", "node-dyn16", s16, [])
        assert exc_s16.value.field == "fixed_ip"

    def test_cross_mask_subnet_migration_expand_shrink_and_offset_preservation(self) -> None:
        h = f"pbkdf2_sha256${MIN_ITERATIONS}${'aa' * 16}${'bb' * 32}"

        # 1) /24 -> /22 across different RFC1918 blocks preserves offset, expires_at & iroutes
        accts_s24 = [
            Account("node1", h, True, "10.8.0.2", "2027-12-31", ("192.168.20.0/24",)),
            Account("node2", h, False, "10.8.0.99", "", ()),
            Account("emp1", h, True, "", "2027-06-30", ()),
        ]
        target_s22 = IPv4Network("172.20.0.0/22")
        conflicts = compute_subnet_conflicts(
            accts_s24, target_s22, old_subnet=IPv4Network("10.8.0.0/24")
        )
        assert [(c.username, c.old_ip, c.remapped_ip) for c in conflicts] == [
            ("node1", "10.8.0.2", "172.20.0.2"),
            ("node2", "10.8.0.99", "172.20.0.99"),
        ]

        with pytest.raises(ValidationError):
            apply_subnet_migration(
                accts_s24,
                target_s22,
                SubnetChangeStrategy.ABORT,
                old_subnet=IPv4Network("10.8.0.0/24"),
            )

        remapped = apply_subnet_migration(
            accts_s24,
            target_s22,
            SubnetChangeStrategy.REMAP_OFFSET,
            old_subnet=IPv4Network("10.8.0.0/24"),
        )
        assert remapped[0].fixed_ip == "172.20.0.2"
        assert remapped[0].expires_at == "2027-12-31"
        assert remapped[0].iroutes == ("192.168.20.0/24",)
        assert remapped[1].fixed_ip == "172.20.0.99"
        assert remapped[1].enabled is False
        assert remapped[2].fixed_ip == ""

        # 2) Same network base expansion 10.8.0.0/24 -> 10.8.0.0/22 has zero conflicts
        assert (
            compute_subnet_conflicts(
                accts_s24,
                IPv4Network("10.8.0.0/22"),
                old_subnet=IPv4Network("10.8.0.0/24"),
            )
            == []
        )

        # 3) Shrinking /22 -> /24 when an account uses offset 200 (10.8.0.200 > /24 static max 99)
        accts_s22 = [
            Account("node-low", h, True, "10.8.0.15", "", ()),
            Account("node-high", h, True, "10.8.0.200", "2028-01-01", ("192.168.30.0/24",)),
        ]
        shrink_target = IPv4Network("10.20.0.0/24")
        shrink_conflicts = compute_subnet_conflicts(
            accts_s22, shrink_target, old_subnet=IPv4Network("10.8.0.0/22")
        )
        assert [(c.username, c.old_ip, c.remapped_ip) for c in shrink_conflicts] == [
            ("node-low", "10.8.0.15", "10.20.0.15"),
            ("node-high", "10.8.0.200", ""),
        ]
        # REMAP_OFFSET must reject lossy out-of-bounds offset
        with pytest.raises(ValidationError, match="超出目标网段静态保留池区间"):
            apply_subnet_migration(
                accts_s22,
                shrink_target,
                SubnetChangeStrategy.REMAP_OFFSET,
                old_subnet=IPv4Network("10.8.0.0/22"),
            )
        # CLEAR_CONFLICTS succeeds and preserves iroutes & expires_at
        cleared = apply_subnet_migration(
            accts_s22,
            shrink_target,
            SubnetChangeStrategy.CLEAR_CONFLICTS,
            old_subnet=IPv4Network("10.8.0.0/22"),
        )
        assert [(a.username, a.fixed_ip, a.iroutes) for a in cleared] == [
            ("node-low", "", ()),
            ("node-high", "", ("192.168.30.0/24",)),
        ]

        # 4) /16 -> /16 multi-octet relative offset (offset 300: 10.8.1.44 -> 10.99.1.44)
        accts_s16 = [Account("node-s16", h, True, "10.8.1.44")]
        migrated_s16 = apply_subnet_migration(
            accts_s16,
            IPv4Network("10.99.0.0/16"),
            SubnetChangeStrategy.REMAP_OFFSET,
            old_subnet=IPv4Network("10.8.0.0/16"),
        )
        assert migrated_s16[0].fixed_ip == "10.99.1.44"

    def test_validate_bind_ip_accepts_unicast_and_rejects_unspecified_multicast_broadcast(
        self,
    ) -> None:
        assert validate_bind_ip("") == ""
        assert validate_bind_ip("   ") == ""
        assert validate_bind_ip("192.168.1.10") == "192.168.1.10"
        assert validate_bind_ip("127.0.0.1") == "127.0.0.1"
        assert validate_bind_ip("2001:db8::10") == "2001:db8::10"
        assert validate_bind_ip("[2001:db8::10]") == "2001:db8::10"

        for bad_bind in (
            "0.0.0.0",
            "::",
            "[::]",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "fe80::1%eth0",
            "192.168.1.10:1194",
            "vpn.example.com",
            "192.168.1.999",
        ):
            with pytest.raises(ValidationError) as exc_info:
                validate_bind_ip(bad_bind)
            assert exc_info.value.field == "bind_ip"

    def test_validate_push_routes_deduplicates_and_rejects_default_loopback_and_vpn_overlap(
        self,
    ) -> None:
        vpn_sub = IPv4Network("10.8.0.0/22")
        assert validate_push_routes("", vpn_sub) == ()
        routes = validate_push_routes(
            "172.16.0.0/16, 192.168.10.0/24; 172.16.0.0/16\n203.0.113.5/32",
            vpn_sub,
        )
        assert routes == (
            IPv4Network("172.16.0.0/16"),
            IPv4Network("192.168.10.0/24"),
            IPv4Network("203.0.113.5/32"),
        )

        for bad_route in (
            "0.0.0.0/0",          # Default route -> must use redirect_gateway
            "127.0.0.0/8",        # Loopback network
            "127.0.0.1/32",       # Loopback host
            "169.254.0.0/16",     # Link-local
            "224.0.0.0/24",       # Multicast
            "240.0.0.0/24",       # Reserved
            "10.8.0.0/22",        # Exact VPN subnet overlap
            "10.8.1.0/24",        # Subset of /22 VPN subnet
            "10.8.0.0/16",        # Superset of /22 VPN subnet
            "10.0.0.0/7",         # Prefix < /8
            "192.168.10.1/24",    # Host bits not zeroed
            "192.168.10.0",       # Missing prefix length
        ):
            with pytest.raises(ValidationError) as exc_info:
                validate_push_routes(bad_route, vpn_sub)
            assert exc_info.value.field == "push_routes"

        # Exceeding 32 routes rejected
        too_many = [f"172.16.{i}.0/24" for i in range(33)]
        with pytest.raises(ValidationError, match="32"):
            validate_push_routes(too_many, vpn_sub)

    def test_validate_dns_servers_and_dns_domain(self) -> None:
        assert validate_dns_servers("") == ()
        assert validate_dns_servers("223.5.5.5, 114.114.114.114; 223.5.5.5 10.8.0.1") == (
            "223.5.5.5",
            "114.114.114.114",
            "10.8.0.1",
        )

        for bad_dns in (
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "2001:4860:4860::8888",
            "dns.google",
            "1.1.1.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 223.5.5.5",  # >4 servers
        ):
            with pytest.raises(ValidationError) as exc_dns:
                validate_dns_servers(bad_dns)
            assert exc_dns.value.field == "dns_servers"

        assert validate_dns_domain("") == ""
        assert validate_dns_domain("  Corp.Internal  ") == "corp.internal"
        assert validate_dns_domain("hq-01.example.co.uk") == "hq-01.example.co.uk"

        for bad_dom in (
            "localhost",
            "dev.localhost",
            ".corp.internal",
            "corp.internal.",
            "corp..internal",
            "-corp.internal",
            "corp.123",
            "2001:db8::1",
            "corp internal",
            "a" * 60 + "." + "b" * 60 + ".internal",  # >128 chars
        ):
            with pytest.raises(ValidationError) as exc_dom:
                validate_dns_domain(bad_dom)
            assert exc_dom.value.field == "dns_domain"

    def test_validate_expires_at_and_account_is_expired_calendar_semantics(self) -> None:
        assert validate_expires_at("") == ""
        assert validate_expires_at("  2026-12-31  ") == "2026-12-31"
        assert validate_expires_at("2028-02-29") == "2028-02-29"  # Leap year

        for bad_date in (
            "2026-02-30",
            "2026-02-29",
            "2026-04-31",
            "2026-13-01",
            "2026-00-10",
            "0000-01-01",
            "2026/12/31",
            "2026-1-1",
            "20261231",
            "2026-W05-1",  # 10-char ISO week format trap!
            "-026-12-31",
        ):
            with pytest.raises(ValidationError) as exc_exp:
                validate_expires_at(bad_date)
            assert exc_exp.value.field == "expires_at"

        h = f"pbkdf2_sha256${MIN_ITERATIONS}${'aa' * 16}${'bb' * 32}"
        permanent = Account("emp-perm", h, True, "", "", ())
        assert permanent.is_expired(date(2099, 1, 1)) is False

        expiring = Account("emp-temp", h, True, "", "2026-12-31", ())
        assert expiring.is_expired(date(2026, 12, 30)) is False
        assert expiring.is_expired(date(2026, 12, 31)) is False  # Valid all day on expiry date
        assert expiring.is_expired(date(2027, 1, 1)) is True     # Expired starting next day

    def test_validate_iroutes_rejects_vpn_overlap_push_overlap_and_peer_account_overlap(
        self,
    ) -> None:
        h = f"pbkdf2_sha256${MIN_ITERATIONS}${'aa' * 16}${'bb' * 32}"
        vpn_sub = IPv4Network("10.8.0.0/22")
        push_routes = (IPv4Network("172.16.0.0/16"),)
        existing = [
            Account("branch-bj", h, True, "10.8.0.2", "", ("192.168.10.0/24", "10.50.0.0/16")),
        ]

        assert (
            validate_iroutes(
                "",
                username="branch-sh",
                vpn_subnet=vpn_sub,
                push_routes=push_routes,
                existing_accounts=existing,
            )
            == ()
        )

        valid_ir = validate_iroutes(
            "192.168.20.0/24; 10.60.0.0/16, 192.168.20.0/24",
            username="branch-sh",
            vpn_subnet=vpn_sub,
            push_routes=push_routes,
            existing_accounts=existing,
        )
        assert valid_ir == ("192.168.20.0/24", "10.60.0.0/16")

        # Updating own account keeps own iroutes without self-conflict
        assert validate_iroutes(
            "192.168.10.0/24; 10.50.0.0/16",
            username="branch-bj",
            vpn_subnet=vpn_sub,
            push_routes=push_routes,
            existing_accounts=existing,
        ) == ("192.168.10.0/24", "10.50.0.0/16")

        for bad_ir in (
            "10.8.1.0/24",                        # Overlaps VPN /22 subnet
            "10.8.0.0/16",                        # Superset of VPN subnet
            "172.16.20.0/24",                     # Overlaps push_routes (172.16.0.0/16)
            "192.168.10.0/25",                    # Overlaps branch-bj iroute (192.168.10.0/24)
            "10.50.1.0/24",                       # Overlaps branch-bj iroute (10.50.0.0/16)
            "192.168.0.0/16; 192.168.20.0/24",    # Self-overlap within same account
            "8.8.8.0/24",                         # Non-RFC1918 public subnet
            "100.64.0.0/24",                      # CGNAT non-RFC1918
            "192.168.20.1/24",                    # Host bits set
            "192.168.20.0/31",                    # Prefix > /30
            "192.168.20.1/32",                    # Host /32 not allowed in iroute
            "10.0.0.0/7",                         # Prefix < /8
            "192.168.20.0",                       # Missing mask
        ):
            with pytest.raises(ValidationError) as exc_ir:
                validate_iroutes(
                    bad_ir,
                    username="branch-sh",
                    vpn_subnet=vpn_sub,
                    push_routes=push_routes,
                    existing_accounts=existing,
                )
            assert exc_ir.value.field == "iroutes"

    def test_validate_network_config_blocks_mgmt_port_7505_and_normalizes_tcp_mssfix(
        self,
    ) -> None:
        cfg = validate_network_config("1194", "UDP", "10.8.0.0/24")
        assert cfg.port == 1194
        assert cfg.proto == "udp"
        assert cfg.mssfix == DEFAULT_MSSFIX
        assert cfg.max_clients == DEFAULT_MAX_CLIENTS
        assert cfg.auth_token_seconds == DEFAULT_AUTH_TOKEN_SECONDS
        assert cfg.log_verb == 3

        # TCP mode normalizes mssfix to 0 in both constructor and validate_network_config
        tcp_direct = ServerNetworkConfig(port=443, proto="tcp", mssfix=1400)
        assert tcp_direct.mssfix == 0
        tcp_validated = validate_network_config(443, "tcp", "10.8.0.0/22", mssfix=1450)
        assert tcp_validated.mssfix == 0

        with pytest.raises(ValidationError, match=str(MGMT_PORT)):
            validate_network_config(MGMT_PORT, "tcp", "10.8.0.0/24")

        for bad_port in (0, -1, 65536, "abc", "", True):
            with pytest.raises(ValidationError):
                validate_network_config(bad_port, "udp", "10.8.0.0/24")  # type: ignore[arg-type]

        with pytest.raises(ValidationError):
            validate_network_config(1194, "quic", "10.8.0.0/24")

        # UDP mssfix boundaries: 0 or 1200..1472
        assert validate_network_config(1194, "udp", "10.8.0.0/24", mssfix=0).mssfix == 0
        assert validate_network_config(1194, "udp", "10.8.0.0/24", mssfix=1200).mssfix == 1200
        assert validate_network_config(1194, "udp", "10.8.0.0/24", mssfix=1472).mssfix == 1472
        for bad_mssfix in (1, 1199, 1473, -10):
            with pytest.raises(ValidationError) as exc_m:
                validate_network_config(1194, "udp", "10.8.0.0/24", mssfix=bad_mssfix)
            assert exc_m.value.field == "mssfix"

        # max_clients bounded by subnet capacity (254 on /24, 4096 on /16)
        assert validate_network_config(1194, "udp", "10.8.0.0/24", max_clients=254).max_clients == 254
        with pytest.raises(ValidationError) as exc_mc:
            validate_network_config(1194, "udp", "10.8.0.0/24", max_clients=255)
        assert exc_mc.value.field == "max_clients"
        assert validate_network_config(1194, "udp", "10.8.0.0/16", max_clients=4096).max_clients == 4096
        with pytest.raises(ValidationError):
            validate_network_config(1194, "udp", "10.8.0.0/16", max_clients=4097)

        # auth_token_seconds: 3600..604800; log_verb: 1..4
        with pytest.raises(ValidationError) as exc_tok:
            validate_network_config(1194, "udp", "10.8.0.0/24", auth_token_seconds=3599)
        assert exc_tok.value.field == "auth_token_seconds"
        with pytest.raises(ValidationError) as exc_verb:
            validate_network_config(1194, "udp", "10.8.0.0/24", log_verb=5)
        assert exc_verb.value.field == "log_verb"


# --------------------------------------------------------------------------- #
# 4. Public IPv4 / IPv6 / RFC 1123 Hostname Validation
# --------------------------------------------------------------------------- #
class TestPublicHostValidation:
    @pytest.mark.parametrize(
        ("raw", "normalized"),
        [
            ("203.0.113.10", "203.0.113.10"),
            ("2001:db8::1", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
            ("vpn.example.com", "vpn.example.com"),
            ("VPN-01.Corp.Example.COM", "vpn-01.corp.example.com"),
            ("a1.io", "a1.io"),
        ],
    )
    def test_valid_public_hosts(self, raw: str, normalized: str) -> None:
        assert validate_public_host(raw) == normalized

    @pytest.mark.parametrize(
        "bad_host",
        [
            "",
            "203.0.113.10:1194",
            "0.0.0.0",
            "::",
            "127.0.0.1",
            "::1",
            "[::1]",
            "localhost",
            "vpn.localhost",
            "169.254.1.10",
            "fe80::1",
            "2001:db8::1%eth0",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "192.168.1.999",
            "host.123",
            "-bad.example.com",
            "bad-.example.com",
            ".example.com",
            "example.com.",
            "a..b.com",
            "vpn example.com",
            'vpn"example.com',
            "a" * 64 + ".com",
        ],
    )
    def test_invalid_public_hosts_rejected(self, bad_host: str) -> None:
        with pytest.raises(ValidationError) as exc_info:
            validate_public_host(bad_host)
        assert exc_info.value.field == "public_host"


# --------------------------------------------------------------------------- #
# 5. 14-Field Bijective server.ovpn Codec, client.ovpn, Status v3 & Firewall
# --------------------------------------------------------------------------- #
class TestConfigCodecAndParsers:
    @staticmethod
    def _sample_paths() -> RuntimePaths:
        app_dir = Path(r"C:\OpenVPN Manager")
        data_dir = app_dir / "data"
        ovpn_dir = Path(r"C:\Program Files\OpenVPN")
        return RuntimePaths(
            app_dir=app_dir,
            data_dir=data_dir,
            openvpn_dir=ovpn_dir,
            bin_dir=ovpn_dir / "bin",
            config_dir=ovpn_dir / "config-auto",
            log_dir=ovpn_dir / "log",
            openvpn_exe=ovpn_dir / "bin" / "openvpn.exe",
            openssl_exe=ovpn_dir / "bin" / "openssl.exe",
        )

    def test_server_config_default_and_14_field_bijective_roundtrip_matrix(self) -> None:
        paths = self._sample_paths()
        assert APP_VERSION == "1.0.0"
        assert DATA_CIPHERS == "AES-256-GCM:AES-128-GCM"

        # Case 1: Default UDP /24 baseline (mssfix=1400)
        udp_default = ServerNetworkConfig()
        udp_text = build_server_config(paths, udp_default, mgmt_port=17505)
        assert "server 10.8.0.0 255.255.255.0 nopool" in udp_text
        assert "ifconfig-pool 10.8.0.100 10.8.0.254 255.255.255.0" in udp_text
        assert "dh none" in udp_text
        assert "tls-groups X25519:secp256r1" in udp_text
        assert "tls-version-min 1.3" in udp_text
        assert "data-ciphers AES-256-GCM:AES-128-GCM\n" in udp_text
        assert "CHACHA20-POLY1305" not in udp_text
        assert "\nauth " not in udp_text
        assert "auth-gen-token 86400 external-auth" in udp_text
        assert "mssfix 1400\n" in udp_text
        assert "max-clients 150\n" in udp_text
        assert "verb 3\n" in udp_text
        assert "client-to-client" not in udp_text
        assert "disable-dco" not in udp_text
        assert "duplicate-cn" not in udp_text

        parsed_default = parse_applied_server_config(udp_text)
        assert parsed_default.network == udp_default
        assert parsed_default.applied_iroutes == ()
        assert parsed_default.mgmt_host == "127.0.0.1"
        assert parsed_default.mgmt_port == 17505
        assert Path(parsed_default.auth_exe) == paths.auth_exe
        assert Path(parsed_default.server_log) == paths.server_log

        # Case 2: Enterprise full-featured UDP /22 with IPv4 bind_ip, push_routes + client_iroutes
        #         set-difference separation, redirect_gateway + DNS -> block-outside-dns, DOMAIN,
        #         c2c + disable-dco, duplicate_cn, custom mssfix/max_clients/token/verb
        ent_udp = ServerNetworkConfig(
            port=11940,
            proto="udp",
            subnet=IPv4Network("10.8.0.0/22"),
            client_to_client=True,
            bind_ip="192.168.1.10",
            push_routes=(IPv4Network("172.16.0.0/16"), IPv4Network("10.200.1.0/24")),
            redirect_gateway=True,
            dns_servers=("223.5.5.5", "10.8.0.1"),
            dns_domain="corp.internal",
            duplicate_cn=True,
            mssfix=1360,
            max_clients=500,
            auth_token_seconds=43200,
            log_verb=4,
        )
        iroutes_in = ("192.168.30.0/24", "192.168.20.0/24")
        ent_text = build_server_config(
            paths, ent_udp, mgmt_port=17505, client_iroutes=iroutes_in
        )
        assert "local 192.168.1.10\n" in ent_text
        assert "proto udp\n" in ent_text
        assert "server 10.8.0.0 255.255.252.0 nopool\n" in ent_text
        assert "ifconfig-pool 10.8.1.0 10.8.3.254 255.255.252.0\n" in ent_text
        assert "client-to-client\ndisable-dco\n" in ent_text
        assert "duplicate-cn\n" in ent_text
        assert "route 192.168.20.0 255.255.255.0\n" in ent_text
        assert 'push "route 192.168.20.0 255.255.255.0"\n' in ent_text
        assert "\nroute 172.16.0.0" not in ent_text  # Own push_route MUST NOT emit top-level route
        assert 'push "route 172.16.0.0 255.255.0.0"\n' in ent_text
        assert 'push "redirect-gateway def1"\n' in ent_text
        assert 'push "block-outside-dns"\n' in ent_text
        assert 'push "dhcp-option DNS 223.5.5.5"\n' in ent_text
        assert 'push "dhcp-option DOMAIN corp.internal"\n' in ent_text
        assert "mssfix 1360\n" in ent_text
        assert "max-clients 500\n" in ent_text
        assert "auth-gen-token 43200 external-auth\n" in ent_text
        assert "verb 4\n" in ent_text

        parsed_ent = parse_applied_server_config(ent_text)
        assert parsed_ent.network == ent_udp
        assert parsed_ent.applied_iroutes == (
            IPv4Network("192.168.20.0/24"),
            IPv4Network("192.168.30.0/24"),
        )

        # Case 3: UDP with mssfix=0 (explicitly disabled) & redirect_gateway without DNS (no block-outside-dns)
        #         plus IPv6 bind_ip -> proto udp6 lossless roundtrip
        udp6_no_mssfix = ServerNetworkConfig(
            port=21194,
            proto="udp",
            subnet=IPv4Network("10.10.0.0/16"),
            bind_ip="2001:db8::88",
            redirect_gateway=True,
            dns_servers=(),
            mssfix=0,
            max_clients=2000,
            auth_token_seconds=604800,
            log_verb=2,
        )
        udp6_text = build_server_config(paths, udp6_no_mssfix, mgmt_port=17505)
        assert "local 2001:db8::88\n" in udp6_text
        assert "proto udp6\n" in udp6_text
        assert "mssfix" not in udp6_text
        assert 'push "redirect-gateway def1"\n' in udp6_text
        assert "block-outside-dns" not in udp6_text

        parsed_udp6 = parse_applied_server_config(udp6_text)
        assert parsed_udp6.network == udp6_no_mssfix
        assert parsed_udp6.network.mssfix == 0

        # Case 4: TCP with IPv6 bind_ip -> proto tcp6-server & automatic mssfix=0 normalization
        tcp6_cfg = ServerNetworkConfig(
            port=8443,
            proto="tcp",
            subnet=IPv4Network("172.16.10.0/23"),
            client_to_client=False,
            bind_ip="2001:db8::99",
            push_routes=(IPv4Network("192.168.88.0/24"),),
            mssfix=1400,  # Normalized to 0 by __post_init__
            max_clients=300,
            auth_token_seconds=3600,
            log_verb=1,
        )
        assert tcp6_cfg.mssfix == 0
        tcp6_text = build_server_config(paths, tcp6_cfg, mgmt_port=17505)
        assert "local 2001:db8::99\n" in tcp6_text
        assert "proto tcp6-server\n" in tcp6_text
        assert "explicit-exit-notify" not in tcp6_text
        assert "connect-freq" not in tcp6_text
        assert "mssfix" not in tcp6_text

        parsed_tcp6 = parse_applied_server_config(tcp6_text)
        assert parsed_tcp6.network == tcp6_cfg

    def test_parse_applied_server_config_errors(self) -> None:
        with pytest.raises(ConfigDriftError):
            parse_applied_server_config("")
        with pytest.raises(ConfigDriftError):
            parse_applied_server_config('port 1194\nproto udp\nca "unterminated\n')
        with pytest.raises(ConfigDriftError):
            parse_applied_server_config("port 1194\nproto udp\n")

    def test_client_config_employee_vs_node_custom_pass_file_and_dual_stack_proto(self) -> None:
        ca_pem = "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----"
        ta_pem = "-----BEGIN OpenVPN Static key V1-----\n0123...\n-----END OpenVPN Static key V1-----"
        udp_cfg = ServerNetworkConfig(port=1194, proto="udp", subnet=IPv4Network("10.8.0.0/24"))
        tcp_cfg = ServerNetworkConfig(port=443, proto="tcp", subnet=IPv4Network("10.8.0.0/24"))

        emp_udp4 = build_client_config("vpn.example.com", udp_cfg, ca_pem, ta_pem, unattended_node=False)
        assert "proto udp\n" in emp_udp4
        assert "remote vpn.example.com 1194\n" in emp_udp4
        assert "data-ciphers AES-256-GCM:AES-128-GCM\n" in emp_udp4
        assert "auth-user-pass\n" in emp_udp4
        assert "auth-nocache\n" in emp_udp4
        assert ".pass" not in emp_udp4

        node_tcp6 = build_client_config(
            "[2001:db8::9]",
            tcp_cfg,
            ca_pem,
            ta_pem,
            unattended_node=True,
            pass_filename="srv-app01.pass",
        )
        assert "proto tcp6-client\n" in node_tcp6
        assert "remote 2001:db8::9 443\n" in node_tcp6
        assert "auth-user-pass srv-app01.pass\n" in node_tcp6
        assert "auth-nocache" not in node_tcp6

        emp_udp6 = build_client_config("2001:db8::9", udp_cfg, ca_pem, ta_pem, unattended_node=False)
        assert "proto udp6\n" in emp_udp6

        emp_tcp4 = build_client_config("203.0.113.5", tcp_cfg, ca_pem, ta_pem, unattended_node=False)
        assert "proto tcp-client\n" in emp_tcp4

        with pytest.raises(PkiError):
            build_client_config("vpn.example.com", udp_cfg, ca_pem + "\n</ca>", ta_pem)
        with pytest.raises(PkiError):
            build_client_config("vpn.example.com", udp_cfg, ca_pem, ta_pem + "\n</tls-crypt>")

    def test_parse_status_v3_tab_delimited_and_custom_header_order(self) -> None:
        raw_lines = [
            "TITLE\tOpenVPN 2.7.10 x86_64-w64-mingw32",
            "TIME\t2026-12-04 03:30:00\t1796326200",
            "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since",
            "CLIENT_LIST\talice\t203.0.113.8:54321\t10.8.0.100\t\t1048576\t2097152\t2026-12-04 03:00:00",
            "CLIENT_LIST\tsrv-node1\t198.51.100.2:41000\t10.8.0.2\t\t512\t1024\t2026-12-04 02:00:00",
            "HEADER\tROUTING_TABLE\tVirtual Address\tCommon Name",
            "ROUTING_TABLE\t10.8.0.2\tsrv-node1",
            "END",
        ]
        sessions = parse_status_v3(raw_lines)
        assert sessions == [
            OnlineSession(
                cn="alice",
                real_addr="203.0.113.8:54321",
                virtual_ip="10.8.0.100",
                bytes_rx=1048576,
                bytes_tx=2097152,
                connected_since="2026-12-04 03:00:00",
            ),
            OnlineSession(
                cn="srv-node1",
                real_addr="198.51.100.2:41000",
                virtual_ip="10.8.0.2",
                bytes_rx=512,
                bytes_tx=1024,
                connected_since="2026-12-04 02:00:00",
            ),
        ]

        reordered = [
            "HEADER\tCLIENT_LIST\tBytes Sent\tBytes Received\tUsername\tReal Address\tVirtual Address\tConnected Since",
            "CLIENT_LIST\t900\t300\tbob\t192.0.2.9:1194\t\t2026-12-04 03:10:00",
        ]
        assert parse_status_v3(reordered) == [
            OnlineSession(
                cn="bob",
                real_addr="192.0.2.9:1194",
                virtual_ip="-",
                bytes_rx=300,
                bytes_tx=900,
                connected_since="2026-12-04 03:10:00",
            )
        ]

    def test_build_node_readme_uses_dedicated_filenames_and_well_known_sids(self) -> None:
        cfg = ServerNetworkConfig(port=1194, proto="udp", subnet=IPv4Network("10.8.0.0/22"))
        readme = build_node_readme(
            "srv-app01",
            "10.8.0.2",
            "vpn.example.com",
            cfg,
            ovpn_file="srv-app01.ovpn",
            pass_file="srv-app01.pass",
        )
        assert "srv-app01.ovpn" in readme
        assert "srv-app01.pass" in readme
        assert "systemctl enable --now openvpn-client@srv-app01" in readme
        assert "*S-1-5-18:R" in readme
        assert "*S-1-5-32-544:F" in readme
        assert r"NT SERVICE\OpenVPNService:R" in readme
        assert "/L" in readme
        assert "/inheritance:r" in readme
        assert "localport=<业务端口>" in readme
        assert "Administrators:" not in readme

    def test_build_firewall_commands_basic_vs_routing_nat_powershell(self) -> None:
        assert format_bytes(0) == "0 B"
        assert format_bytes(1024) == "1.0 KB"

        basic_cfg = ServerNetworkConfig(port=1194, proto="udp", subnet=IPv4Network("10.8.0.0/22"))
        basic_fw = build_firewall_commands(basic_cfg, has_iroutes=False)
        assert "protocol=UDP localport=1194" in basic_fw
        assert "Set-NetIPInterface" not in basic_fw
        assert "New-NetNat" not in basic_fw

        # Enabling push_routes, redirect_gateway, OR has_iroutes emits PowerShell forwarding + NetNat
        for routing_cfg, has_ir in (
            (
                ServerNetworkConfig(
                    port=1194,
                    proto="udp",
                    subnet=IPv4Network("10.8.0.0/22"),
                    push_routes=(IPv4Network("172.16.0.0/16"),),
                ),
                False,
            ),
            (
                ServerNetworkConfig(
                    port=443,
                    proto="tcp",
                    subnet=IPv4Network("10.8.0.0/22"),
                    redirect_gateway=True,
                ),
                False,
            ),
            (basic_cfg, True),
        ):
            routed_fw = build_firewall_commands(routing_cfg, has_iroutes=has_ir)
            assert f"protocol={routing_cfg.proto.upper()} localport={routing_cfg.port}" in routed_fw
            assert "Set-NetIPInterface -AddressFamily IPv4 -Forwarding Enabled" in routed_fw
            assert "IPEnableRouter" in routed_fw
            assert 'New-NetNat -Name "OpenVPN-NAT" -InternalIPInterfaceAddressPrefix "10.8.0.0/22"' in routed_fw

    def test_release_version_single_source_of_truth_is_1_0_0(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        assert APP_VERSION == "1.0.0"

        pyproject_data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
        assert pyproject_data["project"]["version"] == APP_VERSION == "1.0.0"

        readme_text = (repo_root / "README.md").read_text(encoding="utf-8")
        assert f"`v{APP_VERSION}`" in readme_text

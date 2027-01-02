"""What the tests of AdGuard Home need."""

import asyncio
import secrets
from pathlib import Path

import pytest
from pytest_homeassistant_app import App, AppDefaults, wait_until

CONFIG = "/data/adguard/AdGuardHome.yaml"
DEFAULT_CONFIG = (
    Path(__file__).parent.parent / "adguard/rootfs/etc/adguard/AdGuardHome.yaml"
).read_text()

# AdGuard Home answers these by itself, so without the internet
RULES = """
user_rules:
  - "|nas.example^$dnsrewrite=NOERROR;A;192.0.2.10"
"""


ENCRYPTION = """
tls:
  enabled: true
  port_https: 8443
  port_dns_over_tls: 0
  port_dns_over_quic: 0
  certificate_path: /ssl/fullchain.pem
  private_key_path: /ssl/privkey.pem
"""


def dns_query(name: str) -> bytes:
    """Return the DNS message that asks for the IPv4 address of a name."""
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return (
        secrets.token_bytes(2)
        + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        + labels
        + b"\x00\x00\x01\x00\x01"
    )


def ipv4_address(answer: bytes) -> str:
    """Return the address at the end of a DNS message with one answer."""
    assert answer[3] & 0x0F == 0, "The DNS server answered with an error"
    assert answer[6:8] == b"\x00\x01", "There should be one answer"
    return ".".join(str(number) for number in answer[-4:])


async def resolve(app: App, name: str) -> str:
    """Ask the app for the IPv4 address of a name, like a device on the network."""
    answer: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()

    class Client(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: object) -> None:
            if not answer.done():
                answer.set_result(data)

    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        Client, remote_addr=app.address("53/udp")
    )
    try:
        async with asyncio.timeout(10):
            transport.sendto(dns_query(name))
            return ipv4_address(await answer)
    except TimeoutError:
        pytest.fail("The DNS server did not answer")
    finally:
        transport.close()


async def wait_until_blocked(app: App, name: str) -> None:
    """Wait for new rules, as AdGuard Home loads those together with its big lists."""

    async def is_blocked() -> bool:
        try:
            return await resolve(app, name) == "0.0.0.0"
        except AssertionError:
            return False

    await wait_until(is_blocked, f"AdGuard Home did not block {name}", timeout=10)


@pytest.fixture
def app_defaults() -> AppDefaults:
    """The web interface is also available without Ingress, which is off by default."""
    return {"ports": {"80/tcp": 80}}

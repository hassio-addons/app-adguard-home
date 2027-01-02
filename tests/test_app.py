"""Tests for AdGuard Home."""

import asyncio
import secrets
from pathlib import Path

import pytest
from pytest_homeassistant_app import App, StartApp, Supervisor, check_login
from pytest_homeassistant_app.basics import *

CONFIG = "/data/adguard/AdGuardHome.yaml"
DEFAULT_CONFIG = (
    Path(__file__).parent.parent / "adguard/rootfs/etc/adguard/AdGuardHome.yaml"
).read_text()

# AdGuard Home answers these by itself, so without the internet
RULES = """
user_rules:
  - "|nas.example^$dnsrewrite=NOERROR;A;192.0.2.10"
"""

# The password is "secret"
USERS = """
users:
  - name: me
    password: $2y$04$ZzntniiQT2TSLSrCMIvJdORi47qK2tWQU2MxE2pGz3el0WClxkbD6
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


async def test_blocks_ads_right_after_installing(app: App) -> None:
    """Devices can use it without a restart, and rules of the user work right away."""
    rules = ["||ads.example^", "|nas.example^$dnsrewrite=NOERROR;A;192.0.2.10"]
    response = await app.ingress.post(
        "/control/filtering/set_rules", json={"rules": rules}
    )
    assert response.ok, response.text

    assert await resolve(app, "ads.example") == "0.0.0.0"
    assert await resolve(app, "nas.example") == "192.0.2.10"


async def test_login_with_ssl(shared_app: App, supervisor: Supervisor) -> None:
    """Direct access needs a user of Home Assistant."""
    await check_login(supervisor, shared_app.port(80))


@pytest.mark.app(options={"ssl": False})
async def test_login_without_ssl(app: App, supervisor: Supervisor) -> None:
    """Direct access also needs a user without SSL."""
    await check_login(supervisor, app.port(80))


async def test_direct_access_with_ipv6(shared_app: App) -> None:
    """Direct access isn't only there for IPv4."""
    if not await shared_app.run("sh", "-c", "cat /proc/net/if_inet6 || true"):
        pytest.skip("This machine has no IPv6")
    status = await shared_app.run(
        *("curl", "--silent", "--insecure", "--output", "/dev/null"),
        *("--write-out", "%{http_code}", "https://[::1]:80/"),
    )
    assert status.strip() == "401"


@pytest.mark.app(
    options={"leave_front_door_open": True},
    files={CONFIG: DEFAULT_CONFIG + USERS},
)
async def test_own_login(app: App) -> None:
    """With the front door open, AdGuard Home can ask for its own login instead."""
    status = "/control/status"
    assert (await app.port(80).get(status)).status == 401
    assert (await app.port(80).get(status, auth=("me", "wrong"))).status == 401
    assert (await app.port(80).get(status, auth=("me", "secret"))).ok


@pytest.mark.app(files={CONFIG: DEFAULT_CONFIG + RULES + ENCRYPTION})
async def test_encryption_of_adguard_home(app: App) -> None:
    """Ingress keeps working with it, and devices can use DNS over HTTPS."""
    assert (await app.ingress.get("/control/status")).ok

    response = await app.port(80).post(
        "/dns-query",
        data=dns_query("nas.example"),
        headers={"Content-Type": "application/dns-message"},
    )
    assert response.ok, response.text
    assert ipv4_address(response.body) == "192.0.2.10"


async def check_web_interface(app: App) -> None:
    """Check that only direct access needs a user of Home Assistant."""
    status = "/control/status"
    response = await app.ingress.get(status)
    assert response.ok, response.text
    assert response.json()["running"] is True
    assert (await app.port(80).get(status)).status == 401
    assert (
        await app.port(80).get(status, auth=("homeassistant", "wrong"))
    ).status == 401


@pytest.mark.parametrize(
    "encryption",
    [
        ENCRYPTION.replace("fullchain.pem", "missing.pem"),
        ENCRYPTION.replace("fullchain.pem", "privkey.pem"),
        ENCRYPTION.replace("fullchain.pem", "missing.pem") + "  force_https: true\n",
    ],
    ids=["missing", "damaged", "only_https"],
)
async def test_encryption_with_a_bad_certificate(
    start_app: StartApp, encryption: str
) -> None:
    """The user can still get in to change it, and devices keep their DNS."""
    app = await start_app(files={CONFIG: DEFAULT_CONFIG + RULES + encryption})
    await app.wait_until_ready()
    await check_web_interface(app)
    assert await resolve(app, "nas.example") == "192.0.2.10"


@pytest.mark.app(files={CONFIG: DEFAULT_CONFIG + RULES + ENCRYPTION})
async def test_turns_encryption_off(app: App) -> None:
    """The web interface doesn't go away with it, also not until a restart."""
    settings = (await app.ingress.get("/control/tls/status")).json()
    settings["enabled"] = False
    response = await app.ingress.post("/control/tls/configure", json=settings)
    assert response.ok, response.text
    await check_web_interface(app)
    await app.restart()
    await check_web_interface(app)


@pytest.mark.app(
    options={
        "safebrowsing_block_host": "unsafe.example",
        "parental_block_host": "family.example",
    }
)
async def test_block_hosts(app: App) -> None:
    """AdGuard Home uses them, as it drops what it doesn't know from its file."""
    hosts = ".filtering | (.safebrowsing_block_host, .parental_block_host)"
    found = await app.run("yq", hosts, CONFIG)
    assert found.split() == ["unsafe.example", "family.example"]


async def test_missing_certificate(start_app: StartApp) -> None:
    """The app tells what is wrong, instead of only not starting."""
    app = await start_app(options={"certfile": "missing.pem"})
    assert await app.wait_for_exit() != 0
    assert "'certfile' option does not exist" in await app.logs()


async def test_is_discovered(start_app: StartApp, supervisor: Supervisor) -> None:
    """Home Assistant gets what the integration needs to connect."""
    await start_app()
    request = await supervisor.wait_for_request("POST", "/discovery")
    assert request.json() == {
        "service": "adguard",
        "config": {"host": "127.0.0.1", "port": 45158},
    }


@pytest.mark.app(files={CONFIG: "", f"{CONFIG}.bak": DEFAULT_CONFIG + RULES})
async def test_restores_a_damaged_configuration(app: App) -> None:
    """The user keeps their settings if the file is damaged, like by a power outage."""
    await app.wait_for_log("Restoring the copy")
    assert await resolve(app, "nas.example") == "192.0.2.10"


async def test_damaged_configuration_without_a_copy(start_app: StartApp) -> None:
    """It doesn't start without the settings of the user, as if nothing is wrong."""
    app = await start_app(files={CONFIG: ""})
    assert await app.wait_for_exit() != 0
    assert "configuration file is damaged" in await app.logs()


async def test_waits_for_the_network(
    start_app: StartApp, supervisor: Supervisor
) -> None:
    """Devices can use it if the network is only there after the app started."""
    path = "/network/interface/eth0/info"
    await supervisor.respond(path, {"ipv4": {"address": []}, "ipv6": {"address": []}})
    app = await start_app(files={CONFIG: DEFAULT_CONFIG + RULES})
    await app.wait_for_log("Waiting for the host network")

    address = (await app.run("hostname", "-i")).split()[0]
    await supervisor.respond(
        path, {"ipv4": {"address": [f"{address}/23"]}, "ipv6": {"address": []}}
    )
    await app.wait_until_ready()
    assert await resolve(app, "nas.example") == "192.0.2.10"

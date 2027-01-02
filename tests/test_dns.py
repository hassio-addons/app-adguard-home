"""Tests for the DNS server that the devices of the user rely on."""

import base64

import pytest
from conftest import (
    CONFIG,
    DEFAULT_CONFIG,
    ENCRYPTION,
    RULES,
    dns_query,
    ipv4_address,
    resolve,
    wait_until_blocked,
)
from pytest_homeassistant_app import App, StartApp, Supervisor

NETWORK = "/network/interface/eth0/info"


async def change(app: App, path: str, settings: dict[str, object]) -> None:
    """Change settings like the web interface does."""
    response = await app.ingress.post(f"/control/{path}", json=settings)
    assert response.ok, response.text


@pytest.mark.app(ports={"53/udp": 5353}, files={CONFIG: DEFAULT_CONFIG + RULES})
async def test_port_with_another_number(app: App) -> None:
    """The user can choose another port, like next to another DNS server."""
    assert await resolve(app, "nas.example") == "192.0.2.10"


async def test_without_a_port(start_app: StartApp) -> None:
    """The user hears it if they remove the port, as it can't do without."""
    app = await start_app(ports={"53/udp": None})
    assert await app.wait_for_exit() != 0
    assert "Failed updating AdGuardHome DNS port" in await app.logs()


# A second AdGuard Home, as the server of a provider
OTHER_CONFIG = f"""
http:
  address: 127.0.0.1:3000
{DEFAULT_CONFIG.replace("port: 53", "port: 5300")}{RULES}"""
OTHER_SERVER = """
mkdir /tmp/other
printf "%s" "$1" > /tmp/other/AdGuardHome.yaml
/opt/AdGuardHome/AdGuardHome --work-dir /tmp/other --no-check-update \\
    > /tmp/other/log 2>&1 &
until nc -z 127.0.0.1 5300; do sleep 0.5; done
"""


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
async def test_asks_another_server(app: App, protocol: str) -> None:
    """It gets what it doesn't know from the servers that the user chose."""
    await app.run("sh", "-c", OTHER_SERVER, "-", OTHER_CONFIG)
    server = f"{protocol}://127.0.0.1:5300"
    await change(app, "dns_config", {"upstream_dns": [server]})
    assert await resolve(app, "nas.example") == "192.0.2.10"


async def test_keeps_the_settings(app: App) -> None:
    """What the user changed is still there after a restart."""
    rewrite = {"domain": "tv.example", "answer": "192.0.2.20", "enabled": True}
    await change(app, "rewrite/add", rewrite)
    await change(app, "filtering/set_rules", {"rules": ["||ads.example^"]})
    for _ in range(2):
        assert await resolve(app, "tv.example") == "192.0.2.20"
        await wait_until_blocked(app, "ads.example")
        await app.restart()


@pytest.mark.app(files={CONFIG: DEFAULT_CONFIG + RULES})
async def test_shows_what_devices_ask(app: App) -> None:
    """The user can look up which device asked for what."""
    await resolve(app, "nas.example")
    response = await app.ingress.get("/control/querylog?search=nas.example")
    (found,) = response.json()["data"]
    assert found["question"]["name"] == "nas.example"
    # Not the app itself, as all devices would look the same then
    assert not found["client"].startswith("127.")


# The start of the configuration changed a lot since these
OLD_CONFIG = """
bind_host: 0.0.0.0
bind_port: 3000
dns:
  {addresses}
  port: 53
  upstream_dns:
    - https://dns10.quad9.net/dns-query
  bootstrap_dns:
    - 1.1.1.1:53
  protection_enabled: true
  filtering_enabled: true
user_rules:
  - "|nas.example^$dnsrewrite=NOERROR;A;192.0.2.10"
schema_version: {version}
"""


@pytest.mark.parametrize("version", [6, 7, 8, 20, 28])
async def test_configuration_of_older_versions(
    start_app: StartApp, version: int
) -> None:
    """The user keeps their settings, no matter how old those are."""
    addresses = "bind_host: 0.0.0.0" if version < 8 else "bind_hosts: [0.0.0.0]"
    config = OLD_CONFIG.format(addresses=addresses, version=version)
    app = await start_app(files={CONFIG: config})
    await app.wait_until_ready()
    if version < 7:
        await app.wait_for_log("might need to restart the app once more")
        await app.restart()
    assert await resolve(app, "nas.example") == "192.0.2.10"


async def test_addresses(start_app: StartApp, supervisor: Supervisor) -> None:
    """It listens on all addresses, besides the ones that are not for devices."""
    ipv4 = ["169.254.1.2/16", "192.0.2.2/24"]
    ipv6 = ["fe80::2/64", "fd00::2/64", "2001:db8::2/64"]
    await supervisor.respond(
        NETWORK, {"ipv4": {"address": ipv4}, "ipv6": {"address": ipv6}}
    )
    app = await start_app()
    await app.wait_for_log("Starting AdGuard Home server")
    found = (await app.run("yq", ".dns.bind_hosts[]", f"{CONFIG}.bak")).split()
    assert "169.254.1.2" not in found
    assert {"192.0.2.2", "127.0.0.1", "::1"} <= set(found)
    assert {"fe80::2%eth0", "fd00::2", "2001:db8::2"} <= set(found)


ASK_OVER_TLS = """
exec 3<> /dev/tcp/127.0.0.1/853
(echo "$1" | base64 -d; sleep 1) | ssl_client -I -s 3 -n localhost | base64
"""


async def test_dns_over_tls(start_app: StartApp, supervisor: Supervisor) -> None:
    """Devices like phones can ask their questions encrypted."""
    # That needs each address only once, while the app has just the one here
    address = {"ipv4": {"address": ["127.0.0.2/8"]}, "ipv6": {"address": []}}
    await supervisor.respond(NETWORK, address)
    encryption = ENCRYPTION.replace("tls: 0", "tls: 853")
    app = await start_app(files={CONFIG: DEFAULT_CONFIG + RULES + encryption})
    await app.wait_until_ready()
    query = dns_query("nas.example")
    message = base64.b64encode(len(query).to_bytes(2) + query).decode()
    answer = await app.run("bash", "-c", ASK_OVER_TLS, "-", message)
    # It starts with its length
    assert ipv4_address(base64.b64decode(answer)[2:]) == "192.0.2.10"


async def test_health(app: App) -> None:
    """Home Assistant can restart it when it hangs."""
    assert await app.run_health_check()
    await app.run("pkill", "-STOP", "AdGuardHome")
    assert not await app.run_health_check()
    await app.run("pkill", "-CONT", "AdGuardHome")
    assert await app.run_health_check()


@pytest.mark.parametrize("service", ["adguard", "nginx"])
@pytest.mark.app(files={CONFIG: DEFAULT_CONFIG + RULES})
async def test_crash(app: App, service: str) -> None:
    """It gets back to work by itself when something had a problem."""
    await app.run("s6-svc", "-k", f"/run/service/{service}")
    await app.wait_for_log(f"Service {service} was killed by signal")
    await app.wait_until_ready()
    assert await resolve(app, "nas.example") == "192.0.2.10"


@pytest.mark.parametrize(
    ("service", "program"),
    [("adguard", "/opt/AdGuardHome/AdGuardHome"), ("nginx", "/usr/sbin/nginx")],
)
async def test_cannot_start_again(app: App, service: str, program: str) -> None:
    """Home Assistant hears it if something keeps failing."""
    script = 'printf "#!/bin/sh\\nexit 3\\n" > "$1.new"; chmod +x "$1.new"; '
    script += 'mv "$1.new" "$1"; s6-svc -r "/run/service/$2"'
    await app.run("sh", "-c", script, "-", program, service)
    assert await app.wait_for_exit() == 3
    assert f"Service {service} crashed with exit code 3" in await app.logs()

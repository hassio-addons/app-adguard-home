"""Tests for AdGuard Home."""

import pytest
import trustme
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
from pytest_homeassistant_app import App, OpenPage, StartApp, Supervisor, check_login
from pytest_homeassistant_app.basics import *

# The password is "secret"
USERS = """
users:
  - name: me
    password: $2y$04$ZzntniiQT2TSLSrCMIvJdORi47qK2tWQU2MxE2pGz3el0WClxkbD6
"""


async def test_blocks_ads_right_after_installing(app: App) -> None:
    """Devices can use it without a restart, and rules of the user work right away."""
    rules = ["||ads.example^", "|nas.example^$dnsrewrite=NOERROR;A;192.0.2.10"]
    response = await app.ingress.post(
        "/control/filtering/set_rules", json={"rules": rules}
    )
    assert response.ok, response.text

    await wait_until_blocked(app, "ads.example")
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


# The name of each page is also in the menu
PAGES = {
    "settings": "General",
    "dns": "DNS",
    "encryption": "Protocols",
    "clients": "Clients",
    "dhcp": "DHCP",
    "blocklists": "Blocklists",
    "allowlists": "Allowlists",
    "dns_rewrites": "DNS rewrites",
    "blocked_services": "Blocked services",
    "logs": "Query log",
    "guide": "Setup guide",
    "custom_rules": "Custom rules",
}


async def test_in_home_assistant(app: App, open_page: OpenPage) -> None:
    """Everything works in the frame that Home Assistant puts it in."""
    page = await open_page(app.ingress)
    address = page.url.split("#")[0]
    problems: list[str] = []
    page.on("pageerror", lambda error: problems.append(error.stack or error.message))
    # This one has no scripts, so it can be the page around it
    await page.goto(f"{address}control/status")
    html = f'<iframe src="{address}" style="width: 1400px; height: 800px"></iframe>'
    await page.evaluate("html => { document.body.innerHTML = html }", html)
    frame = page.frame_locator("iframe")

    for name, title in PAGES.items():
        await frame.locator("body").evaluate(
            "(body, name) => { location.hash = `#/${name}` }", name
        )
        await (
            frame.get_by_text(title, exact=True)
            .locator("visible=true")
            .nth(1)
            .wait_for()
        )
        await page.wait_for_load_state("networkidle")

    await frame.get_by_test_id("user-rules-editor-textarea").fill("||ads.example^")
    async with page.expect_response("**/filtering/set_rules"):
        await frame.get_by_test_id("user-rules-editor-save").click()
    await wait_until_blocked(app, "ads.example")
    assert not problems


RENEW = """
cp /ssl/fullchain.pem /ssl/privkey.pem /tmp/
sed -i "s#/ssl/#/tmp/#" /etc/nginx/servers/direct.conf
nginx -s reload
# The app looks every hour, which is a bit long for a test
printf '#!/bin/sh\\nexec /bin/sleep 1\\n' > /usr/local/bin/sleep
chmod +x /usr/local/bin/sleep
s6-svc -r /run/service/nginx-certificates
/bin/sleep 3
"""


async def test_renewed_certificate(app: App) -> None:
    """Direct access uses a new certificate without a restart, but not a bad one."""
    await app.run("sh", "-c", RENEW)
    await app.run("sh", "-c", "echo nothing > /tmp/fullchain.pem")
    await app.wait_for_log("NGINX can't use the new one")
    assert (await app.port(80).get("/")).status == 401

    authority = trustme.CA()
    certificate = authority.issue_cert("renewed.example")
    for name, content in (
        ("authority", authority.cert_pem),
        ("privkey", certificate.private_key_pem),
        ("fullchain", certificate.cert_chain_pems[0]),
    ):
        script = 'printf "%s" "$1" > "/tmp/$2.pem"'
        await app.run("sh", "-c", script, "-", content.bytes().decode(), name)
    await app.wait_for_log("NGINX now uses the new one")
    await app.run(
        *("curl", "--silent", "--cacert", "/tmp/authority.pem"),
        *("--resolve", "renewed.example:80:127.0.0.1", "https://renewed.example:80"),
    )

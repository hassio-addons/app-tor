"""Tests for Tor."""

import asyncio
import re
from base64 import b32decode, b64encode
from typing import Any

import pytest
from pytest_homeassistant_app import App, StartApp, Supervisor
from pytest_homeassistant_app.basics import *

FOLDER = "/ssl/tor/hidden_service"
ALLOWED = f"{FOLDER}/authorized_clients"
OBFS4 = (
    "obfs4 192.0.2.3:443 EFC6A00EE6272355C023862378AC77F935F091E4 "
    "cert=KkdWiWlfetJG9SFrzX8g1teBbgxtsc0zPiN5VLxqNNH+iudVW48CoH/XVXPQntbivXIqZA "
    "iat-mode=0"
)
WEBTUNNEL = (
    "webtunnel 192.0.2.4:1 DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF "
    "url=https://bridge.example/5m9yq0j4 ver=0.0.1"
)
SNOWFLAKE = (
    "snowflake 192.0.2.5:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 "
    "fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 "
    "url=https://broker.example/ front=www.example ice=stun:stun.example:3478"
)


def stealth(*names: str) -> dict[str, Any]:
    """Return the options that only let these clients in."""
    return {"stealth": True, "client_names": list(names)}


async def read_address(app: App) -> str:
    """Return the onion address."""
    return (await app.read_file(f"{FOLDER}/hostname")).strip()


async def read_settings(app: App, name: str) -> list[str]:
    """Return the values that Tor got for a setting."""
    lines = (await app.read_file("/etc/tor/torrc")).splitlines()
    return [line.partition(" ")[2] for line in lines if line.startswith(f"{name} ")]


async def read_allowed(app: App) -> set[str]:
    """Return the clients that Tor lets in, it lets everyone in without any."""
    names = (await app.run("ls", ALLOWED)).split()
    return {name.removesuffix(".auth") for name in names}


async def read_key(app: App, name: str) -> str:
    """Return the file that the user copies to a client."""
    return (await app.read_file(f"{FOLDER}/clients/{name}.auth_private")).strip()


async def is_open(app: App, port: int) -> bool:
    """Return if something outside of the app gets an answer on a port."""
    host, number = app.address(port)
    try:
        async with asyncio.timeout(5):
            reader, writer = await asyncio.open_connection(host, number)
            # Both proxies refuse this by themselves, without using the Tor network
            writer.write(b"CONNECT 127.0.0.1:1 HTTP/1.0\r\n\r\n")
            answer = await reader.read(10)
            writer.close()
    except OSError:
        return False
    return answer.startswith(b"HTTP/1.0 ")


async def test_tells_the_address(app: App) -> None:
    """The log has the onion address, and that stays the same."""
    address = await read_address(app)
    assert re.fullmatch(r"[a-z2-7]{56}\.onion", address)
    assert f"Address: {address}" in await app.logs()

    await app.restart()
    assert await read_address(app) == address
    assert f"Address: {address}" in await app.logs()


async def test_new_address(app: App) -> None:
    """The user gets another address by deleting the files."""
    address = await read_address(app)
    await app.run("sh", "-c", f"rm -r {FOLDER}/*")
    await app.restart()
    assert await read_address(app) != address


async def test_others_cannot_read_the_keys(app: App) -> None:
    """Only the app itself can read the keys."""
    assert (await app.run("stat", "-c", "%a", FOLDER)).strip() == "700"


@pytest.mark.parametrize(
    ("socks", "http_tunnel"), [(True, False), (False, True)], ids=["socks", "http"]
)
async def test_proxies(start_app: StartApp, *, socks: bool, http_tunnel: bool) -> None:
    """Others can only use a proxy that is on."""
    app = await start_app(options={"socks": socks, "http_tunnel": http_tunnel})
    # Tor also starts once to make the address
    name = "HTTP tunnel" if http_tunnel else "Socks"
    await app.wait_for_log(f"Opened {name} listener", times=2)
    assert await is_open(app, 9050) == socks
    assert await is_open(app, 9080) == http_tunnel


@pytest.mark.app(options={"hidden_services": False, "ports": []})
async def test_only_a_proxy(app: App) -> None:
    """The proxies work without offering anything on Tor."""
    assert await is_open(app, 9050)
    assert await read_settings(app, "HiddenServiceDir") == []
    assert "Address:" not in await app.logs()


@pytest.mark.parametrize(
    ("port", "expected"),
    [(8123, ["80 homeassistant:8123", "8123 homeassistant:8123"]), (80, None)],
    ids=["default", "80"],
)
async def test_finds_the_port(
    start_app: StartApp, supervisor: Supervisor, port: int, expected: list[str] | None
) -> None:
    """Home Assistant is on port 80, and also on the port that it has itself."""
    await supervisor.respond("/core/info", {"port": port})
    app = await start_app()
    await app.wait_until_ready()
    found = await read_settings(app, "HiddenServicePort")
    assert found == (expected or ["80 homeassistant:80"])


PORTS = {
    "homeassistant:8123:8080": "8080 homeassistant:8123",
    "192.168.1.60:8123:8081": "8081 192.168.1.60:8123",
    "homeassistant:8124": "8124 homeassistant:8124",
    "192.168.1.60:8125": "8125 192.168.1.60:8125",
    "8123:8082": "8082 homeassistant:8123",
    "8123": "8123 homeassistant:8123",
    "22": "22 homeassistant:22",
}


@pytest.mark.app(options={"ports": list(PORTS)})
async def test_ports(app: App) -> None:
    """All ways to write a port work."""
    assert await read_settings(app, "HiddenServicePort") == list(PORTS.values())


@pytest.mark.app(options=stealth("phone", "laptop"))
async def test_stealth(app: App) -> None:
    """Each client gets a key of its own, that keeps working."""
    address = (await read_address(app)).removesuffix(".onion")
    assert await read_allowed(app) == {"phone", "laptop"}

    keys = [await read_key(app, name) for name in ("phone", "laptop")]
    assert keys[0] != keys[1]
    for name, key in zip(("phone", "laptop"), keys, strict=True):
        found = re.fullmatch(rf"{address}:descriptor:x25519:([A-Z2-7]{{52}})", key)
        assert found
        # OpenSSL wants 16 bytes in front of a key, and 12 in front of a public one
        private = bytes.fromhex("302e020100300506032b656e04220420")
        private += b32decode(found[1] + "====")
        public = await app.run(
            "sh",
            "-c",
            "echo $1 | base64 -d | openssl pkey -inform DER -pubout -outform DER"
            " | tail -c 32 | base32 | tr -d =",
            "-",
            b64encode(private).decode(),
        )
        allowed = await app.read_file(f"{ALLOWED}/{name}.auth")
        assert allowed.strip() == f"descriptor:x25519:{public.strip()}"

    await app.restart()
    assert [await read_key(app, name) for name in ("phone", "laptop")] == keys


@pytest.mark.app(options=stealth("phone", "laptop"))
async def test_remove_client(app: App) -> None:
    """A client that is not in the options anymore can't get in."""
    phone, laptop = await read_key(app, "phone"), await read_key(app, "laptop")
    await app.set_options(stealth("phone"))
    await app.restart()
    assert await read_allowed(app) == {"phone"}

    # Its old key does not work again either
    await app.set_options(stealth("phone", "laptop"))
    await app.restart()
    assert await read_allowed(app) == {"phone", "laptop"}
    assert await read_key(app, "phone") == phone
    assert await read_key(app, "laptop") != laptop


@pytest.mark.app(options=stealth("phone"))
async def test_turn_off_stealth(app: App) -> None:
    """Everyone with the address gets in, until stealth is on again."""
    key = await read_key(app, "phone")
    await app.set_options({"stealth": False})
    await app.restart()
    assert await read_allowed(app) == set()

    await app.set_options({"stealth": True})
    await app.restart()
    assert await read_allowed(app) == {"phone"}
    assert await read_key(app, "phone") == key


@pytest.mark.parametrize(
    "bridge", [OBFS4, WEBTUNNEL, SNOWFLAKE], ids=["obfs4", "webtunnel", "snowflake"]
)
async def test_bridges(start_app: StartApp, bridge: str) -> None:
    """Tor only uses the bridge, with the program that it needs."""
    app = await start_app(options={"bridges": [bridge], "log_level": "debug"})
    name = bridge.split()[0]
    await app.wait_for_log(f"Successfully registered transport {name}")
    assert await read_settings(app, "Bridge") == [bridge]
    assert await read_settings(app, "UseBridges") == ["1"]


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"ports": []}, 'Please configure the "ports" option'),
        ({"stealth": True}, 'Please configure the "client_names" option'),
    ],
    ids=["ports", "client_names"],
)
async def test_does_not_start(
    start_app: StartApp, options: dict[str, Any], message: str
) -> None:
    """The app tells what is missing."""
    app = await start_app(options=options)
    assert await app.wait_for_exit() != 0
    assert message in await app.logs()

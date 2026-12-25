import asyncio
import collections
import textwrap
from dataclasses import dataclass
from typing import Callable
from unittest import mock

import pytest

from mitmproxy import options
from mitmproxy.connection import Server
from mitmproxy.proxy import commands
from mitmproxy.proxy import layer
from mitmproxy.proxy import server
from mitmproxy.proxy import server_hooks
from mitmproxy.proxy.events import Event
from mitmproxy.proxy.events import HookCompleted
from mitmproxy.proxy.events import Start
from mitmproxy.proxy.mode_specs import ProxyMode


class MockConnectionHandler(server.SimpleConnectionHandler):
    hook_handlers: dict[str, mock.Mock | Callable]

    def __init__(self):
        super().__init__(
            reader=mock.Mock(),
            writer=mock.Mock(),
            options=options.Options(),
            mode=ProxyMode.parse("regular"),
            hook_handlers=collections.defaultdict(lambda: mock.Mock()),
        )


@pytest.mark.parametrize("result", ("success", "killed", "failed"))
async def test_open_connection(result, monkeypatch):
    handler = MockConnectionHandler()
    server_connect = handler.hook_handlers["server_connect"]
    server_connected = handler.hook_handlers["server_connected"]
    server_connect_error = handler.hook_handlers["server_connect_error"]
    server_disconnected = handler.hook_handlers["server_disconnected"]

    match result:
        case "success":
            monkeypatch.setattr(
                asyncio,
                "open_connection",
                mock.AsyncMock(return_value=(mock.MagicMock(), mock.MagicMock())),
            )
            monkeypatch.setattr(
                MockConnectionHandler, "handle_connection", mock.AsyncMock()
            )
        case "failed":
            monkeypatch.setattr(
                asyncio, "open_connection", mock.AsyncMock(side_effect=OSError)
            )
        case "killed":

            def _kill(d: server_hooks.ServerConnectionHookData) -> None:
                d.server.error = "do not connect"

            server_connect.side_effect = _kill

    await handler.open_connection(
        commands.OpenConnection(connection=Server(address=("server", 1234)))
    )

    assert server_connect.call_args[0][0].server.address == ("server", 1234)

    assert server_connected.called == (result == "success")
    assert server_connect_error.called == (result != "success")

    assert server_disconnected.called == (result == "success")


class ReopenLayer(layer.Layer):
    """Opens the server connection again each time it fails, up to `attempts` times."""

    attempts = 2
    errors: list[str | None]

    def __init__(self, context):
        super().__init__(context)
        self.errors = []

    def _handle_event(self, event: Event) -> layer.CommandGenerator[None]:
        if isinstance(event, Start):
            while len(self.errors) < self.attempts:
                err = yield commands.OpenConnection(self.context.server)
                self.errors.append(err)
                if not err:
                    break


@pytest.mark.parametrize("result", ("no_address", "killed", "failed"))
async def test_reopen_connection_after_failure(result, monkeypatch, caplog):
    """A layer can open the same connection again after it failed to open."""
    handler = MockConnectionHandler()
    handler.layer = ReopenLayer(handler.layer.context)
    handler.layer.context.server = Server(address=("server", 1234))
    open_connection = mock.AsyncMock(side_effect=OSError("refused"))
    monkeypatch.setattr(asyncio, "open_connection", open_connection)

    match result:
        case "no_address":
            handler.layer.context.server.address = None
        case "killed":

            def _kill(d: server_hooks.ServerConnectionHookData) -> None:
                d.server.error = "do not connect"

            handler.hook_handlers["server_connect"].side_effect = _kill

    await handler.server_event(Start())
    for _ in range(10):
        await asyncio.sleep(0)

    assert "mitmproxy has crashed" not in caplog.text
    assert len(handler.layer.errors) == 2
    assert all(handler.layer.errors)
    # The failed server keeps its error, so the second attempt is refused without dialling again.
    assert open_connection.call_count == (1 if result == "failed" else 0)
    assert handler.layer.context.server not in handler.transports


async def test_reopen_connection_on_client_disconnect(monkeypatch, caplog):
    """A connection that a layer opens while the others are being cancelled is waited for as well."""
    open_started = asyncio.Event()
    never = asyncio.Event()

    async def open_connection(*_, **__):
        open_started.set()
        await never.wait()

    monkeypatch.setattr(asyncio, "open_connection", open_connection)

    client_done = asyncio.Event()

    async def read(_):
        await client_done.wait()
        return b""

    handler = MockConnectionHandler()
    reader = handler.transports[handler.client].reader
    assert isinstance(reader, mock.Mock)
    reader.read = read
    handler.layer = ReopenLayer(handler.layer.context)
    handler.layer.context.server = Server(address=("server", 1234))

    task = asyncio.create_task(handler.handle_client())
    await open_started.wait()
    client_done.set()
    await asyncio.wait_for(task, 1)

    assert "mitmproxy has crashed" not in caplog.text
    assert handler.layer.errors == [
        "client disconnected",
        "Connection killed: client disconnected",
    ]
    assert handler.layer.context.server not in handler.transports


async def test_no_reentrancy(capsys):
    class ReentrancyTestLayer(layer.Layer):
        def handle_event(self, event: Event) -> layer.CommandGenerator[None]:
            if isinstance(event, Start):
                print("Starting...")
                yield FastHook()
                print("Start completed.")
            elif isinstance(event, HookCompleted):
                print(f"Hook completed (must not happen before start is completed).")

        def _handle_event(self, event: Event) -> layer.CommandGenerator[None]:
            raise NotImplementedError

    @dataclass
    class FastHook(commands.StartHook):
        pass

    handler = MockConnectionHandler()
    handler.layer = ReentrancyTestLayer(handler.layer.context)

    # This instead would fail: handler._server_event(Start())
    await handler.server_event(Start())
    await asyncio.sleep(0)

    assert capsys.readouterr().out == textwrap.dedent(
        """\
        Starting...
        Start completed.
        Hook completed (must not happen before start is completed).
        """
    )

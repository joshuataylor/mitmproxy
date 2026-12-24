import copy
import ssl
from logging import DEBUG

import pytest

from mitmproxy import dns
from mitmproxy.addons.proxyauth import ProxyAuth
from mitmproxy.connection import Client
from mitmproxy.connection import ConnectionState
from mitmproxy.connection import Server
from mitmproxy.dns import DNSFlow
from mitmproxy.http import HTTPFlow
from mitmproxy.proxy import layers
from mitmproxy.proxy.commands import CloseConnection
from mitmproxy.proxy.commands import Log
from mitmproxy.proxy.commands import OpenConnection
from mitmproxy.proxy.commands import RequestWakeup
from mitmproxy.proxy.commands import SendData
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.events import ConnectionClosed
from mitmproxy.proxy.events import DataReceived
from mitmproxy.proxy.layer import NextLayer
from mitmproxy.proxy.layer import NextLayerHook
from mitmproxy.proxy.layers import http
from mitmproxy.proxy.layers import modes
from mitmproxy.proxy.layers import quic
from mitmproxy.proxy.layers import tcp
from mitmproxy.proxy.layers import tls
from mitmproxy.proxy.layers import udp
from mitmproxy.proxy.layers.dns import DnsRequestHook
from mitmproxy.proxy.layers.dns import DnsResponseHook
from mitmproxy.proxy.layers.dns import pack_message
from mitmproxy.proxy.layers.http import HTTPMode
from mitmproxy.proxy.layers.http._hooks import HttpConnectUpstreamHook
from mitmproxy.proxy.layers.tcp import TcpMessageHook
from mitmproxy.proxy.layers.tcp import TcpStartHook
from mitmproxy.proxy.layers.tls import ClientHelloData
from mitmproxy.proxy.layers.tls import ClientTLSLayer
from mitmproxy.proxy.layers.tls import TlsClienthelloHook
from mitmproxy.proxy.layers.tls import TlsStartClientHook
from mitmproxy.proxy.layers.tls import TlsStartServerHook
from mitmproxy.proxy.mode_specs import ProxyMode
from mitmproxy.tcp import TCPFlow
from mitmproxy.test import taddons
from mitmproxy.test import tflow
from mitmproxy.test import tutils
from mitmproxy.udp import UDPFlow
from test.mitmproxy.proxy.layers.quic.test__stream_layers import (
    client_hello as quic_client_hello,
)
from test.mitmproxy.proxy.layers.test_tls import reply_tls_start_client
from test.mitmproxy.proxy.layers.test_tls import reply_tls_start_server
from test.mitmproxy.proxy.layers.test_tls import SSLTest
from test.mitmproxy.proxy.tutils import Placeholder
from test.mitmproxy.proxy.tutils import Playbook
from test.mitmproxy.proxy.tutils import reply
from test.mitmproxy.proxy.tutils import reply_next_layer


def test_upstream_https(tctx):
    """
    Test mitmproxy in HTTPS upstream mode with another mitmproxy instance upstream.
    In other words:

    mitmdump --mode upstream:https://localhost:8081 --ssl-insecure
    mitmdump -p 8081
    curl -x localhost:8080 -k http://example.com
    """
    tctx1 = Context(
        Client(
            peername=("client", 1234),
            sockname=("127.0.0.1", 8080),
            timestamp_start=1605699329,
            state=ConnectionState.OPEN,
        ),
        copy.deepcopy(tctx.options),
    )
    tctx1.client.proxy_mode = ProxyMode.parse(
        "upstream:https://example.mitmproxy.org:8081"
    )
    tctx2 = Context(
        Client(
            peername=("client", 4321),
            sockname=("127.0.0.1", 8080),
            timestamp_start=1605699329,
            state=ConnectionState.OPEN,
        ),
        copy.deepcopy(tctx.options),
    )
    assert tctx2.client.proxy_mode == ProxyMode.parse("regular")
    del tctx

    proxy1 = Playbook(modes.HttpUpstreamProxy(tctx1), hooks=False)
    proxy2 = Playbook(modes.HttpProxy(tctx2), hooks=False)

    upstream = Placeholder(Server)
    server = Placeholder(Server)
    clienthello = Placeholder(bytes)
    serverhello = Placeholder(bytes)
    request = Placeholder(bytes)
    tls_finished = Placeholder(bytes)
    response = Placeholder(bytes)

    assert (
        proxy1
        >> DataReceived(
            tctx1.client,
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        << NextLayerHook(Placeholder(NextLayer))
        >> reply_next_layer(lambda ctx: http.HttpLayer(ctx, HTTPMode.upstream))
        << OpenConnection(upstream)
        >> reply(None)
        << TlsStartServerHook(Placeholder())
        >> reply_tls_start_server(alpn=b"http/1.1")
        << SendData(upstream, clienthello)
    )
    assert upstream().address == ("example.mitmproxy.org", 8081)
    assert upstream().sni == "example.mitmproxy.org"
    assert (
        proxy2
        >> DataReceived(tctx2.client, clienthello())
        << NextLayerHook(Placeholder(NextLayer))
        >> reply_next_layer(ClientTLSLayer)
        << TlsStartClientHook(Placeholder())
        >> reply_tls_start_client(alpn=b"http/1.1")
        << SendData(tctx2.client, serverhello)
    )
    assert (
        proxy1
        # forward serverhello to proxy1
        >> DataReceived(upstream, serverhello())
        << SendData(upstream, request)
    )
    assert (
        proxy2
        >> DataReceived(tctx2.client, request())
        << SendData(tctx2.client, tls_finished)
        << NextLayerHook(Placeholder(NextLayer))
        >> reply_next_layer(lambda ctx: http.HttpLayer(ctx, HTTPMode.regular))
        << OpenConnection(server)
        >> reply(None)
        << SendData(server, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        >> DataReceived(server, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        << SendData(tctx2.client, response)
    )
    assert server().address == ("example.com", 80)

    assert (
        proxy1
        >> DataReceived(upstream, tls_finished() + response())
        << SendData(tctx1.client, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    )


@pytest.mark.parametrize("keep_host_header", [True, False])
def test_reverse_proxy(tctx, keep_host_header):
    """Test mitmproxy in reverse proxy mode.

    - make sure that we connect to the right host
    - make sure that we respect keep_host_header
    - make sure that we include non-standard ports in the host header (#4280)
    """
    server = Placeholder(Server)
    tctx.client.proxy_mode = ProxyMode.parse("reverse:http://localhost:8000")
    tctx.options.connection_strategy = "lazy"
    tctx.options.keep_host_header = keep_host_header
    assert (
        Playbook(modes.ReverseProxy(tctx), hooks=False)
        >> DataReceived(tctx.client, b"GET /foo HTTP/1.1\r\nHost: example.com\r\n\r\n")
        << NextLayerHook(Placeholder(NextLayer))
        >> reply_next_layer(lambda ctx: http.HttpLayer(ctx, HTTPMode.transparent))
        << OpenConnection(server)
        >> reply(None)
        << SendData(
            server,
            b"GET /foo HTTP/1.1\r\n"
            b"Host: "
            + (b"example.com" if keep_host_header else b"localhost:8000")
            + b"\r\n\r\n",
        )
        >> DataReceived(server, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        << SendData(tctx.client, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    )
    assert server().address == ("localhost", 8000)


def test_reverse_dns(tctx):
    tctx.client.transport_protocol = "udp"
    tctx.server.transport_protocol = "udp"

    f = Placeholder(dns.DNSFlow)
    server = Placeholder(Server)
    tctx.client.proxy_mode = ProxyMode.parse("reverse:dns://8.8.8.8:53")
    tctx.options.connection_strategy = "lazy"
    assert (
        Playbook(modes.ReverseProxy(tctx), hooks=False)
        >> DataReceived(tctx.client, tflow.tdnsreq().packed)
        << NextLayerHook(Placeholder(NextLayer))
        >> reply_next_layer(layers.DNSLayer)
        << layers.dns.DnsRequestHook(f)
        >> reply(None)
        << OpenConnection(server)
        >> reply(None)
        << SendData(tctx.server, tflow.tdnsreq().packed)
    )
    assert server().address == ("8.8.8.8", 53)


@pytest.mark.parametrize("keep_host_header", [True, False])
def test_quic(tctx: Context, keep_host_header: bool):
    with taddons.context():
        tctx.options.keep_host_header = keep_host_header
        tctx.server.sni = "other.example.com"
        tctx.client.proxy_mode = ProxyMode.parse("reverse:quic://example.org:443")
        client_hello = Placeholder(bytes)

        def set_settings(data: quic.QuicTlsData):
            data.settings = quic.QuicTlsSettings()

        assert (
            Playbook(modes.ReverseProxy(tctx))
            << OpenConnection(tctx.server)
            >> reply(None)
            >> DataReceived(tctx.client, b"\x00")
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(layers.ServerQuicLayer)
            << quic.QuicStartServerHook(Placeholder(quic.QuicTlsData))
            >> reply(side_effect=set_settings)
            << SendData(tctx.server, client_hello)
            << RequestWakeup(Placeholder(float))
        )
        assert tctx.server.address == ("example.org", 443)
        assert quic.quic_parse_client_hello_from_datagrams([client_hello()]).sni == (
            "other.example.com" if keep_host_header else "example.org"
        )


def test_udp(tctx: Context):
    tctx.client.proxy_mode = ProxyMode.parse("reverse:udp://1.2.3.4:5")
    flow = Placeholder(UDPFlow)
    assert (
        Playbook(modes.ReverseProxy(tctx))
        << OpenConnection(tctx.server)
        >> reply(None)
        >> DataReceived(tctx.client, b"test-input")
        << NextLayerHook(Placeholder(NextLayer))
        >> reply_next_layer(layers.UDPLayer)
        << udp.UdpStartHook(flow)
        >> reply()
        << udp.UdpMessageHook(flow)
        >> reply()
        << SendData(tctx.server, b"test-input")
    )
    assert tctx.server.address == ("1.2.3.4", 5)
    assert len(flow().messages) == 1
    assert flow().messages[0].content == b"test-input"


@pytest.mark.parametrize("patch", [True, False])
@pytest.mark.parametrize("connection_strategy", ["eager", "lazy"])
def test_reverse_proxy_tcp_over_tls(
    tctx: Context, monkeypatch, patch, connection_strategy
):
    """
    Test
        client --TCP-- mitmproxy --TCP over TLS-- server
    reverse proxying.
    """

    flow = Placeholder(TCPFlow)
    data = Placeholder(bytes)
    tctx.client.proxy_mode = ProxyMode.parse("reverse:https://localhost:8000")
    tctx.options.connection_strategy = connection_strategy
    playbook = Playbook(modes.ReverseProxy(tctx))
    if connection_strategy == "eager":
        (
            playbook
            << OpenConnection(tctx.server)
            >> DataReceived(tctx.client, b"\x01\x02\x03")
            >> reply(None, to=OpenConnection(tctx.server))
        )
    else:
        (playbook >> DataReceived(tctx.client, b"\x01\x02\x03"))
    if patch:
        (
            playbook
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(tcp.TCPLayer)
            << TcpStartHook(flow)
            >> reply()
        )
        if connection_strategy == "lazy":
            (
                playbook
                # only now we open a connection
                << OpenConnection(tctx.server)
                >> reply(None)
            )
        assert (
            playbook << TcpMessageHook(flow) >> reply() << SendData(tctx.server, data)
        )
        assert data() == b"\x01\x02\x03"
    else:
        (
            playbook
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(tls.ServerTLSLayer)
        )
        if connection_strategy == "lazy":
            (
                playbook
                << NextLayerHook(Placeholder(NextLayer))
                >> reply_next_layer(tcp.TCPLayer)
                << TcpStartHook(flow)
                >> reply()
                << OpenConnection(tctx.server)
                >> reply(None)
            )
        assert (
            playbook
            << TlsStartServerHook(Placeholder())
            >> reply_tls_start_server()
            << SendData(tctx.server, data)
        )
        assert tls.parse_client_hello(data()).sni == "localhost"


@pytest.mark.parametrize("connection_strategy", ["eager", "lazy"])
def test_transparent_tcp(tctx: Context, connection_strategy):
    flow = Placeholder(TCPFlow)
    tctx.options.connection_strategy = connection_strategy
    tctx.server.address = ("address", 22)

    playbook = Playbook(modes.TransparentProxy(tctx))
    if connection_strategy == "lazy":
        assert playbook
    else:
        assert (
            playbook
            << OpenConnection(tctx.server)
            >> reply(None)
            >> DataReceived(tctx.server, b"hello")
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(tcp.TCPLayer)
            << TcpStartHook(flow)
            >> reply()
            << TcpMessageHook(flow)
            >> reply()
            << SendData(tctx.client, b"hello")
        )
        assert flow().messages[0].content == b"hello"
        assert not flow().messages[0].from_client

    assert tctx.server.address == ("address", 22)


def test_reverse_eager_connect_failure(tctx: Context):
    """
    Test
        client --TCP-- mitmproxy --TCP over TLS-- server
    reverse proxying.
    """

    tctx.client.proxy_mode = ProxyMode.parse("reverse:https://localhost:8000")
    tctx.options.connection_strategy = "eager"
    playbook = Playbook(modes.ReverseProxy(tctx))
    assert (
        playbook
        << OpenConnection(tctx.server)
        >> reply("IPoAC unstable")
        << CloseConnection(tctx.client)
        >> ConnectionClosed(tctx.client)
    )


def test_transparent_eager_connect_failure(tctx: Context):
    """Test that we recover from a transparent mode connect error."""
    tctx.options.connection_strategy = "eager"
    tctx.server.address = ("address", 22)

    assert (
        Playbook(modes.TransparentProxy(tctx), logs=True)
        << OpenConnection(tctx.server)
        >> reply("something something")
        << CloseConnection(tctx.client)
        >> ConnectionClosed(tctx.client)
    )


@pytest.mark.parametrize("connection_strategy", ["eager", "lazy"])
def test_transparent_upstream_tcp(tctx: Context, connection_strategy):
    """With transparent_upstream, a raw TCP connection goes through a CONNECT to the upstream proxy."""
    tctx.options.connection_strategy = connection_strategy
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.server.address = ("10.1.2.3", 22)
    upstream = Placeholder(Server)

    playbook = Playbook(modes.TransparentProxy(tctx), hooks=False)
    if connection_strategy == "lazy":
        (
            playbook
            >> DataReceived(tctx.client, b"hello")
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(tcp.TCPLayer)
        )
    (
        playbook
        << OpenConnection(upstream)
        >> reply(None)
        << SendData(
            upstream, b"CONNECT 10.1.2.3:22 HTTP/1.1\r\nHost: 10.1.2.3:22\r\n\r\n"
        )
        >> DataReceived(upstream, b"HTTP/1.1 200 Connection established\r\n\r\n")
    )
    if connection_strategy == "eager":
        (
            playbook
            >> DataReceived(tctx.client, b"hello")
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(tcp.TCPLayer)
        )
    assert (
        playbook
        << SendData(upstream, b"hello")
        >> DataReceived(upstream, b"world")
        << SendData(tctx.client, b"world")
    )
    assert upstream().address == ("proxy", 3128)
    assert tctx.server.address == ("10.1.2.3", 22)
    assert tctx.server.via == ("http", ("proxy", 3128))


def test_transparent_upstream_server_greeting(tctx: Context):
    """A server that speaks first (e.g. SMTP) reaches a client that is waiting for it."""
    tctx.options.connection_strategy = "eager"
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.server.address = ("10.1.2.3", 25)
    upstream = Placeholder(Server)

    assert (
        Playbook(modes.TransparentProxy(tctx), hooks=False)
        << OpenConnection(upstream)
        >> reply(None)
        << SendData(
            upstream, b"CONNECT 10.1.2.3:25 HTTP/1.1\r\nHost: 10.1.2.3:25\r\n\r\n"
        )
        >> DataReceived(upstream, b"HTTP/1.1 200 Connection established\r\n\r\n")
        >> DataReceived(upstream, b"220 ready\r\n")
        << NextLayerHook(Placeholder(NextLayer))
        >> reply_next_layer(tcp.TCPLayer)
        << SendData(tctx.client, b"220 ready\r\n")
    )
    assert upstream().address == ("proxy", 3128)


def test_transparent_upstream_https(tctx: Context):
    """An https:// upstream gets a TLS connection, with the proxy's name as SNI, before the CONNECT."""
    tctx.options.transparent_upstream = "https://proxy:3128"
    tctx.server.address = ("10.1.2.3", 22)
    upstream = Placeholder(Server)

    assert (
        Playbook(modes.TransparentProxy(tctx), hooks=False)
        << OpenConnection(upstream)
        >> reply(None)
        << TlsStartServerHook(Placeholder())
        >> reply_tls_start_server()
        << SendData(upstream, Placeholder(bytes))
    )
    assert upstream().address == ("proxy", 3128)
    assert upstream().sni == "proxy"


@pytest.mark.parametrize("connection_strategy", ["eager", "lazy"])
def test_transparent_upstream_refused(tctx: Context, connection_strategy):
    """The client is closed when the upstream proxy refuses the CONNECT."""
    tctx.options.connection_strategy = connection_strategy
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.server.address = ("10.1.2.3", 22)
    upstream = Placeholder(Server)

    playbook = Playbook(modes.TransparentProxy(tctx), hooks=False, logs=True)
    if connection_strategy == "lazy":
        (
            playbook
            >> DataReceived(tctx.client, b"hello")
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(tcp.TCPLayer)
        )
    (
        playbook
        << OpenConnection(upstream)
        >> reply(None)
        << SendData(upstream, Placeholder(bytes))
        >> DataReceived(upstream, b"HTTP/1.1 403 Forbidden\r\n\r\n")
        << Log("proxy:3128: b'HTTP/1.1 403 Forbidden'", DEBUG)
        << CloseConnection(upstream)
    )
    if connection_strategy == "eager":
        playbook << Log(
            "Unable to connect to 10.1.2.3:22 through transparent_upstream: "
            "Upstream proxy proxy:3128 refused HTTP CONNECT request: 403 Forbidden"
        )
    assert playbook << CloseConnection(tctx.client)


@pytest.mark.parametrize("connection_strategy", ["eager", "lazy"])
def test_transparent_upstream_http(tctx: Context, connection_strategy):
    """Plain HTTP from a transparent mode goes through a single CONNECT to the upstream too."""
    tctx.options.connection_strategy = connection_strategy
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.server.address = ("10.1.2.3", 80)
    upstream = Placeholder(Server)

    playbook = Playbook(modes.TransparentProxy(tctx), hooks=False)
    if connection_strategy == "lazy":
        (
            playbook
            >> DataReceived(tctx.client, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(lambda ctx: http.HttpLayer(ctx, HTTPMode.transparent))
        )
    (
        playbook
        << OpenConnection(upstream)
        >> reply(None)
        << SendData(
            upstream, b"CONNECT 10.1.2.3:80 HTTP/1.1\r\nHost: 10.1.2.3:80\r\n\r\n"
        )
        >> DataReceived(upstream, b"HTTP/1.1 200 Connection established\r\n\r\n")
    )
    if connection_strategy == "eager":
        (
            playbook
            >> DataReceived(tctx.client, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(lambda ctx: http.HttpLayer(ctx, HTTPMode.transparent))
        )
    assert (
        playbook
        << SendData(upstream, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        >> DataReceived(upstream, b"HTTP/1.1 204 No Content\r\n\r\n")
        << SendData(tctx.client, b"HTTP/1.1 204 No Content\r\n\r\n")
    )
    assert upstream().address == ("proxy", 3128)


def test_transparent_upstream_tls(tctx: Context):
    """
    TLS interception that needs the server first: the server TLS handshake runs inside the tunnel,
    and the upstream's CONNECT hook (where upstream_auth adds credentials) is called.
    """
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.server.address = ("10.1.2.3", 443)
    # Normally set from the client's SNI by the tlsconfig addon.
    tctx.server.sni = "example.com"
    upstream = Placeholder(Server)
    connect_flow = Placeholder(HTTPFlow)
    server_hello = Placeholder(bytes)

    tssl_client = SSLTest(sni=b"example.com")
    with pytest.raises(ssl.SSLWantReadError):
        tssl_client.do_handshake()

    def server_first(client_hello: ClientHelloData) -> None:
        client_hello.establish_server_tls_first = True

    def tls_stack(ctx: Context) -> tls.ServerTLSLayer:
        server_tls = tls.ServerTLSLayer(ctx)
        server_tls.child_layer = tls.ClientTLSLayer(ctx)
        return server_tls

    assert (
        Playbook(modes.TransparentProxy(tctx))
        << OpenConnection(upstream)
        >> reply(None)
        << HttpConnectUpstreamHook(connect_flow)
        >> reply()
        << SendData(
            upstream, b"CONNECT 10.1.2.3:443 HTTP/1.1\r\nHost: 10.1.2.3:443\r\n\r\n"
        )
        >> DataReceived(upstream, b"HTTP/1.1 200 Connection established\r\n\r\n")
        >> DataReceived(tctx.client, tssl_client.bio_read())
        << NextLayerHook(Placeholder(NextLayer))
        >> reply_next_layer(tls_stack)
        << TlsClienthelloHook(Placeholder())
        >> reply(side_effect=server_first)
        << TlsStartServerHook(Placeholder())
        >> reply_tls_start_server()
        << SendData(upstream, server_hello)
    )
    assert upstream().address == ("proxy", 3128)
    assert connect_flow().request.authority == "10.1.2.3:443"
    # What went to the upstream after the CONNECT is the server-side TLS ClientHello.
    assert tls.parse_client_hello(server_hello()).sni == "example.com"


def test_transparent_upstream_udp_refused(tctx: Context):
    """UDP can't go through a CONNECT, so it's refused rather than sent from this host."""
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.client.transport_protocol = "udp"
    tctx.server.transport_protocol = "udp"
    tctx.server.address = ("10.1.2.3", 443)

    assert (
        Playbook(modes.TransparentProxy(tctx), logs=True)
        << Log("Refusing UDP to 10.1.2.3:443: transparent_upstream can't carry UDP.")
        # The client has no connection handler during Start, so it's closed on the next event.
        >> DataReceived(tctx.client, b"quic")
        << CloseConnection(tctx.client)
        >> DataReceived(tctx.client, b"quic")
        << None
    )


def test_transparent_upstream_udp_refused_closed_first(tctx: Context):
    """A refused UDP client that goes away before sending more needs no close."""
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.client.transport_protocol = "udp"
    tctx.server.transport_protocol = "udp"
    tctx.server.address = ("10.1.2.3", 443)

    assert (
        Playbook(modes.TransparentProxy(tctx), logs=True)
        << Log("Refusing UDP to 10.1.2.3:443: transparent_upstream can't carry UDP.")
        >> ConnectionClosed(tctx.client)
        << None
        >> DataReceived(tctx.client, b"quic")
        << None
    )


def test_transparent_upstream_tcp_dns(tctx: Context):
    """DNS over TCP to a resolver out there goes through the upstream, like any TCP connection."""
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.server.address = ("192.0.2.53", 53)
    upstream = Placeholder(Server)
    query = pack_message(tutils.tdnsreq(), "tcp")

    assert (
        Playbook(modes.TransparentProxy(tctx), hooks=False)
        << OpenConnection(upstream)
        >> reply(None)
        << SendData(
            upstream, b"CONNECT 192.0.2.53:53 HTTP/1.1\r\nHost: 192.0.2.53:53\r\n\r\n"
        )
        >> DataReceived(upstream, b"HTTP/1.1 200 Connection established\r\n\r\n")
        >> DataReceived(tctx.client, query)
        << NextLayerHook(Placeholder(NextLayer))
        >> reply_next_layer(layers.DNSLayer)
        << SendData(upstream, query)
    )
    assert upstream().address == ("proxy", 3128)


@pytest.mark.parametrize("connection_strategy", ["eager", "lazy"])
@pytest.mark.parametrize("transparent_upstream", ["http://proxy:3128", None])
def test_transparent_wireguard_dns_tcp(
    tctx: Context, connection_strategy, transparent_upstream
):
    """
    WireGuard mode's resolver is mitmproxy itself, so nothing is opened before the query is seen.
    With transparent_upstream, no next layer is asked for, as tcp_hosts could pick raw TCP.
    """
    tctx.options.transparent_upstream = transparent_upstream
    tctx.options.connection_strategy = connection_strategy
    tctx.client.proxy_mode = ProxyMode.parse("wireguard")
    tctx.server.address = ("10.0.0.53", 53)
    flow = Placeholder(DNSFlow)
    query = tutils.tdnsreq()
    answer = tutils.tdnsresp()

    def resolve(flow: DNSFlow) -> None:
        flow.response = answer

    playbook = Playbook(modes.TransparentProxy(tctx)) >> DataReceived(
        tctx.client, pack_message(query, "tcp")
    )
    if not transparent_upstream:
        playbook = (
            playbook
            << NextLayerHook(Placeholder(NextLayer))
            >> reply_next_layer(layers.DNSLayer)
        )
    assert (
        playbook
        << DnsRequestHook(flow)
        >> reply(side_effect=resolve)
        << DnsResponseHook(flow)
        >> reply()
        << SendData(tctx.client, pack_message(answer, "tcp"))
    )
    assert tctx.server.via is None


def test_transparent_upstream_wireguard_dns_tcp_forwarded(tctx: Context):
    """
    A query WireGuard mode's resolver can't answer itself is forwarded to a name server
    from this host, not through the upstream.
    """
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.client.proxy_mode = ProxyMode.parse("wireguard")
    tctx.server.address = ("10.0.0.53", 53)
    query = pack_message(
        tutils.tdnsreq(
            questions=[dns.Question("dns.google", dns.types.TXT, dns.classes.IN)]
        ),
        "tcp",
    )

    def forward(flow: DNSFlow) -> None:
        # What the dns_resolver addon does for anything but A and AAAA.
        flow.server_conn.address = ("192.0.2.53", 53)

    assert (
        Playbook(modes.TransparentProxy(tctx))
        >> DataReceived(tctx.client, query)
        << DnsRequestHook(Placeholder(DNSFlow))
        >> reply(side_effect=forward)
        << OpenConnection(tctx.server)
        >> reply(None)
        << SendData(tctx.server, query)
    )
    assert tctx.server.address == ("192.0.2.53", 53)
    assert tctx.server.via is None


UDP_DNS_SERVERS = pytest.mark.parametrize(
    "mode,address",
    [
        ("wireguard", ("10.0.0.53", 53)),
        ("wireguard", ("192.0.2.53", 53)),
        ("local", ("224.0.0.251", 5353)),
    ],
)


@UDP_DNS_SERVERS
def test_transparent_upstream_udp_dns(tctx: Context, mode, address):
    """DNS over UDP is still handled here, see the transparent_upstream option."""
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.client.proxy_mode = ProxyMode.parse(mode)
    tctx.client.transport_protocol = "udp"
    tctx.server.transport_protocol = "udp"
    tctx.server.address = address
    query = pack_message(tutils.tdnsreq(), "udp")

    assert (
        Playbook(modes.TransparentProxy(tctx))
        >> DataReceived(tctx.client, query)
        << DnsRequestHook(Placeholder(DNSFlow))
        >> reply()
        << OpenConnection(tctx.server)
        >> reply(None)
        << SendData(tctx.server, query)
    )
    assert tctx.server.via is None


@UDP_DNS_SERVERS
def test_transparent_upstream_udp_dns_port_not_dns(tctx: Context, mode, address):
    """QUIC to a DNS port is dropped. No next layer is asked for, as it could send it from this host."""
    tctx.options.transparent_upstream = "http://proxy:3128"
    tctx.client.proxy_mode = ProxyMode.parse(mode)
    tctx.client.transport_protocol = "udp"
    tctx.server.transport_protocol = "udp"
    tctx.server.address = address

    assert (
        Playbook(modes.TransparentProxy(tctx))
        >> DataReceived(tctx.client, quic_client_hello)
        << CloseConnection(tctx.client)
    )


CLIENT_HELLO = b"\x05\x01\x00"
SERVER_HELLO = b"\x05\x00"


@pytest.mark.parametrize(
    "address,packed",
    [
        ("127.0.0.1", b"\x01\x7f\x00\x00\x01"),
        (
            "::1",
            b"\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
        ),
        ("example.com", b"\x03\x0bexample.com"),
    ],
)
def test_socks5_success(address: str, packed: bytes, tctx: Context):
    tctx.options.connection_strategy = "eager"
    playbook = Playbook(modes.Socks5Proxy(tctx))
    server = Placeholder(Server)
    nextlayer = Placeholder(NextLayer)
    assert (
        playbook
        >> DataReceived(tctx.client, CLIENT_HELLO)
        << SendData(tctx.client, SERVER_HELLO)
        >> DataReceived(
            tctx.client, b"\x05\x01\x00" + packed + b"\x12\x34applicationdata"
        )
        << OpenConnection(server)
        >> reply(None)
        << SendData(tctx.client, b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        << NextLayerHook(nextlayer)
    )
    assert server().address == (address, 0x1234)
    assert nextlayer().data_client() == b"applicationdata"


def _valid_socks_auth(data: modes.Socks5AuthData):
    data.valid = True


def test_socks5_trickle(tctx: Context):
    ProxyAuth().load(tctx.options)
    tctx.options.proxyauth = "user:password"
    tctx.options.connection_strategy = "lazy"
    playbook = Playbook(modes.Socks5Proxy(tctx))
    for x in b"\x05\x01\x02":
        playbook >> DataReceived(tctx.client, bytes([x]))
    playbook << SendData(tctx.client, b"\x05\x02")
    for x in b"\x01\x04user\x08password":
        playbook >> DataReceived(tctx.client, bytes([x]))
    playbook << modes.Socks5AuthHook(Placeholder())
    playbook >> reply(side_effect=_valid_socks_auth)
    playbook << SendData(tctx.client, b"\x01\x00")
    for x in b"\x05\x01\x00\x01\x7f\x00\x00\x01\x12\x34":
        playbook >> DataReceived(tctx.client, bytes([x]))
    assert playbook << SendData(
        tctx.client, b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    )


@pytest.mark.parametrize(
    "data,err,msg",
    [
        (
            b"GET / HTTP/1.1",
            None,
            "Probably not a SOCKS request but a regular HTTP request. Invalid SOCKS version. Expected 0x05, got 0x47",
        ),
        (b"abcd", None, "Invalid SOCKS version. Expected 0x05, got 0x61"),
        (
            CLIENT_HELLO + b"\x05\x02\x00\x01\x7f\x00\x00\x01\x12\x34",
            SERVER_HELLO + b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00",
            r"Unsupported SOCKS5 request: b'\x05\x02\x00\x01\x7f\x00\x00\x01\x124'",
        ),
        (
            CLIENT_HELLO + b"\x05\x01\x00\xff\x00\x00",
            SERVER_HELLO + b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00",
            r"Unknown address type: 255",
        ),
    ],
)
def test_socks5_err(data: bytes, err: bytes, msg: str, tctx: Context):
    playbook = Playbook(modes.Socks5Proxy(tctx), logs=True) >> DataReceived(
        tctx.client, data
    )
    if err:
        playbook << SendData(tctx.client, err)
    playbook << CloseConnection(tctx.client)
    playbook << Log(msg)
    assert playbook


@pytest.mark.parametrize(
    "client_greeting,server_choice,client_auth,server_resp,address,packed",
    [
        (
            b"\x05\x01\x02",
            b"\x05\x02",
            b"\x01\x04user\x08password",
            b"\x01\x00",
            "127.0.0.1",
            b"\x01\x7f\x00\x00\x01",
        ),
        (
            b"\x05\x02\x01\x02",
            b"\x05\x02",
            b"\x01\x04user\x08password",
            b"\x01\x00",
            "127.0.0.1",
            b"\x01\x7f\x00\x00\x01",
        ),
    ],
)
def test_socks5_auth_success(
    client_greeting: bytes,
    server_choice: bytes,
    client_auth: bytes,
    server_resp: bytes,
    address: bytes,
    packed: bytes,
    tctx: Context,
):
    ProxyAuth().load(tctx.options)
    tctx.options.proxyauth = "user:password"
    server = Placeholder(Server)
    nextlayer = Placeholder(NextLayer)
    playbook = (
        Playbook(modes.Socks5Proxy(tctx), logs=True)
        >> DataReceived(tctx.client, client_greeting)
        << SendData(tctx.client, server_choice)
        >> DataReceived(tctx.client, client_auth)
        << modes.Socks5AuthHook(Placeholder(modes.Socks5AuthData))
        >> reply(side_effect=_valid_socks_auth)
        << SendData(tctx.client, server_resp)
        >> DataReceived(
            tctx.client, b"\x05\x01\x00" + packed + b"\x12\x34applicationdata"
        )
        << OpenConnection(server)
        >> reply(None)
        << SendData(tctx.client, b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        << NextLayerHook(nextlayer)
    )
    assert playbook
    assert server().address == (address, 0x1234)
    assert nextlayer().data_client() == b"applicationdata"


@pytest.mark.parametrize(
    "client_greeting,server_choice,client_auth,err,msg",
    [
        (
            b"\x05\x01\x00",
            None,
            None,
            b"\x05\xff\x00\x01\x00\x00\x00\x00\x00\x00",
            "Client does not support SOCKS5 with user/password authentication.",
        ),
        (
            b"\x05\x02\x00\x02",
            b"\x05\x02",
            b"\x01\x04" + b"user" + b"\x07" + b"errcode",
            b"\x01\x01",
            "authentication failed",
        ),
    ],
)
def test_socks5_auth_fail(
    client_greeting: bytes,
    server_choice: bytes,
    client_auth: bytes,
    err: bytes,
    msg: str,
    tctx: Context,
):
    ProxyAuth().load(tctx.options)
    tctx.options.proxyauth = "user:password"
    playbook = Playbook(modes.Socks5Proxy(tctx), logs=True) >> DataReceived(
        tctx.client, client_greeting
    )
    if server_choice is None:
        playbook << SendData(tctx.client, err)
    else:
        playbook << SendData(tctx.client, server_choice)
        playbook >> DataReceived(tctx.client, client_auth)
        playbook << modes.Socks5AuthHook(Placeholder(modes.Socks5AuthData))
        playbook >> reply()
        playbook << SendData(tctx.client, err)

    playbook << CloseConnection(tctx.client)
    playbook << Log(msg)
    assert playbook


def test_socks5_eager_err(tctx: Context):
    tctx.options.connection_strategy = "eager"
    server = Placeholder(Server)
    assert (
        Playbook(modes.Socks5Proxy(tctx))
        >> DataReceived(tctx.client, CLIENT_HELLO)
        << SendData(tctx.client, SERVER_HELLO)
        >> DataReceived(tctx.client, b"\x05\x01\x00\x01\x7f\x00\x00\x01\x12\x34")
        << OpenConnection(server)
        >> reply("out of socks")
        << SendData(tctx.client, b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
        << CloseConnection(tctx.client)
    )


def test_socks5_premature_close(tctx: Context):
    assert (
        Playbook(modes.Socks5Proxy(tctx), logs=True)
        >> DataReceived(tctx.client, b"\x05")
        >> ConnectionClosed(tctx.client)
        << Log(r"Client closed connection before completing SOCKS5 handshake: b'\x05'")
        << CloseConnection(tctx.client)
    )

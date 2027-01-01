"""Exercise admission, per-frame permits, cleanup and exact-length delivery."""
import asyncio
import base64
import contextlib
import io
import json
import sys
import ssl
import subprocess
import tempfile
from pathlib import Path
import types
import unittest
from unittest.mock import patch

if __package__:
    from . import livekit_audio
else:
    import livekit_audio


class ShutdownTests(unittest.IsolatedAsyncioTestCase):
    async def run_worker(self, *, cleanup=1.5, failure=False, denied=None, burst=False,
                         malformed=False, loss=None):
        def encode(value):
            return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

        claims = dict(sub="listener", iss="issuer", iat=100, nbf=100, exp=145,
                      video=dict(room="room", roomJoin=True, canSubscribe=True,
                                 canPublish=False, canPublishData=False, hidden=False, recorder=False))
        token = encode({"alg": "HS256"}) + "." + encode(claims) + ".fixture"
        lease = dict(cut="c", start="s", service="m", room="room", issuer="issuer",
                     participant="listener", publisher="sender", track="sid", token=token,
                     url="ws://127.0.0.1:1234", until=145, samples=48000 * 30)
        clock = types.SimpleNamespace(now=100)
        clock.time = clock.monotonic = lambda: clock.now
        output = io.TextIOWrapper(io.BytesIO(), newline="\n", write_through=True)
        events = {}
        ns = types.SimpleNamespace
        room = ns(name="room", local_participant=ns(identity="listener"), remote_participants={})
        room.on = lambda name: lambda fn: events.setdefault(name, fn)
        room.off = lambda name, fn: events.pop(name)

        def emit(name, *args):
            if name in events:
                events[name](*args)

        async def connect(url, token, options):
            clock.now += 2
            events["track_subscribed"](ns(sid="sid"), ns(sid="sid", kind=1), ns(identity="sender"))

        async def disconnect():
            self.assertFalse(events)
            clock.now += 1

        async def stream(track, **kwargs):
            self.assertEqual(kwargs["frame_size_ms"], 100)
            self.assertEqual(kwargs["capacity"], 0)
            for i in range(300):
                if i == 3:
                    publisher = ns(identity="sender")
                    other = ns(identity="other")
                    selected = ns(sid="sid", kind=1)
                    emit("track_unpublished", ns(sid="decoy", kind=1), publisher)
                    emit("track_unpublished", selected, other)
                    emit("participant_disconnected", other)
                    if loss:
                        args = {
                            "track_unsubscribed": (ns(sid="sid"), selected, publisher),
                            "track_unpublished": (selected, publisher),
                            "participant_disconnected": (publisher,),
                            "disconnected": (1,),
                            "reconnecting": (),
                        }
                        emit(loss, *args[loss])
                if not burst:
                    await asyncio.sleep(0)
                clock.now += .1
                yield ns(frame=ns(data=memoryview(b"x" * (9598 if malformed else 9600)),
                                  sample_rate=48000, num_channels=1, samples_per_channel=4800))

        room.connect, room.disconnect = connect, disconnect
        disposed = []

        def dispose():
            disposed.append(clock.now)
            clock.now += cleanup
            if failure:
                raise RuntimeError("native failure")

        rtc = types.ModuleType("livekit.rtc")
        rtc.Room, rtc.RoomOptions, rtc.AudioStream = lambda: room, ns, stream
        rtc.TrackKind = ns(KIND_AUDIO=1)
        ffi = ns(FfiClient=ns(instance=ns(_dispose=dispose)))
        modules = {"livekit": ns(rtc=rtc), "livekit.rtc": rtc, "livekit.rtc._ffi_client": ffi}
        reader = asyncio.StreamReader()
        for i in range(302):
            reader.feed_data(b"deny\n" if denied == i else f"allow {i}\n".encode())
        reader.feed_eof()
        with (patch.dict(sys.modules, modules), patch.object(livekit_audio, "time", clock),
              contextlib.redirect_stdout(output)):
            try:
                await livekit_audio.export(lease, reader)
            finally:
                self.assertEqual(len(disposed), 1)
                data = output.buffer.getvalue()
                if failure or cleanup >= 12 or denied is not None or burst or malformed or loss:
                    self.assertFalse(b"PCM_BYTES=" in data, "rejected take emitted audio")
        self.assertAlmostEqual(disposed[0], 133)
        return data

    async def test_full_duration_and_native_release_before_output(self):
        requests, audio = (await self.run_worker()).split(b"PCM_BYTES=2880000\n")
        self.assertEqual(len(requests.splitlines()), 302)
        self.assertEqual(json.loads(requests.splitlines()[-1])[-2:], [301, 1440000])
        self.assertEqual(audio, b"x" * 2880000)

    async def test_overflow_or_truncated_frame_releases_no_audio(self):
        with self.assertRaises(livekit_audio.AudioOverflow):
            await self.run_worker(burst=True)
        with self.assertRaises(PermissionError):
            await self.run_worker(malformed=True)

    async def test_withdrawal_is_distinct_from_queue_overflow(self):
        for event in ("track_unsubscribed", "track_unpublished", "participant_disconnected"):
            with self.subTest(event=event), self.assertRaises(livekit_audio.SelectedTrackLost):
                await self.run_worker(loss=event)

    async def test_disconnect_or_reconnect_releases_no_audio(self):
        for event in ("disconnected", "reconnecting"):
            with self.subTest(event=event), self.assertRaises(asyncio.CancelledError):
                await self.run_worker(loss=event)

    async def test_native_failure_suppresses_audio(self):
        with self.assertRaises(RuntimeError):
            await self.run_worker(failure=True)

    async def test_lease_expired_at_release(self):
        with self.assertRaises(PermissionError):
            await self.run_worker(cleanup=12.1)

    async def test_deny_during_capture_or_after_cleanup(self):
        for denied in (1, 301):
            with self.assertRaises(PermissionError):
                await self.run_worker(denied=denied)

    async def test_tls_bridge_retains_sni_host_and_rejects_redirects(self):
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "key.pem"
            cert = Path(directory) / "cert.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=sfu.example",
                            "-addext", "subjectAltName=DNS:sfu.example,IP:1.1.1.1,IP:2606:4700:4700::1111"],
                           stderr=subprocess.DEVNULL, check=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            names, requests = [], []

            def sni(sock, name, context):
                names.append(name)

            ctx.set_servername_callback(sni)

            async def respond(reader, writer):
                try:
                    requests.append(await reader.readuntil(b"\r\n\r\n"))
                    if len(requests) != 2:
                        writer.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                        await writer.drain()
                        writer.write(await reader.readexactly(4))
                    else:
                        writer.write(b"HTTP/1.1 302 Found\r\nLocation: http://localhost\r\n\r\n")
                    await writer.drain()
                finally:
                    writer.close()

            async with await asyncio.start_server(respond, "127.0.0.1", 0, ssl=ctx) as server:
                port = server.sockets[0].getsockname()[1]
                trust = ssl.create_default_context(cafile=str(cert))
                async def probe(host, context, accepted):
                    with (patch.object(livekit_audio, "endpoint", return_value=f"wss://127.0.0.1:{port}"),
                          patch.object(ssl, "create_default_context", return_value=context)):
                        async with asyncio.timeout(8), livekit_audio.signalling(
                                f"wss://{host}:7443", "real.token.signature") as (target, ticket):
                            self.assertNotEqual(ticket, "real.token.signature")
                            reader, writer = await asyncio.open_connection(
                                "127.0.0.1", int(target.rsplit(":", 1)[1]))
                            writer.write((f"GET /rtc HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
                                          f"Authorization: Bearer {ticket}\r\nUpgrade: websocket\r\n\r\n").encode())
                            await writer.drain()
                            if not accepted:
                                self.assertEqual(await reader.read(), b"")
                            else:
                                self.assertIn(b"101", await reader.readuntil(b"\r\n\r\n"))
                                writer.write(b"ping")
                                await writer.drain()
                                self.assertEqual(await reader.readexactly(4), b"ping")
                            writer.close()
                            await writer.wait_closed()

                await probe("sfu.example", trust, True)
                await probe("sfu.example", trust, False)
                await probe("1.1.1.1", trust, True)
                await probe("[2606:4700:4700::1111]", trust, True)
                self.assertEqual(names, ["sfu.example", "sfu.example", None, None])
                self.assertIn(b"Host: sfu.example:7443", requests[0])
                self.assertIn(b"Host: 1.1.1.1:7443", requests[2])
                self.assertIn(b"Host: [2606:4700:4700::1111]:7443", requests[3])
                for request in requests:
                    self.assertIn(b"Bearer real.token.signature", request)

                # The local peer must never see the actual token. The upstream
                # peer must see no HTTP request at all on TLS validation failure.
                untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                # The server expects its clients to abort these TLS handshakes.
                loop = asyncio.get_running_loop()
                self.addCleanup(loop.set_debug, loop.get_debug())
                loop.set_debug(False)
                await probe("wrong.example", trust, False)
                await probe("1.1.1.2", trust, False)
                await probe("sfu.example", untrusted, False)
                self.assertEqual(len(requests), 4)

    async def test_only_upgrade_and_bearer_ticket_can_forward_credentials(self):
        request = (b"GET /rtc/v1?join_request=fixture HTTP/1.1\r\nHost: localhost\r\n"
                   b"Connection: Upgrade\r\nUpgrade: websocket\r\nAuthorization: Bearer ticket\r\n\r\n")
        for before, after in ((b"/rtc/v1", b"/rtc-unrelated"),
                              (b"Upgrade: websocket", b"X-Upgrade: websocket"),
                              (b"Bearer ticket", b"Bearer not-ticket"),
                              (b"Authorization:", b"X-Authorization:"),
                              (b"Host:", b"Host: another\r\nHost:"),
                              (b"Connection: Upgrade", b"Connection: close")):
            reader = asyncio.StreamReader()
            reader.feed_data(request.replace(before, after))
            reader.feed_eof()
            upstream = asyncio.StreamReader()
            upstream.feed_eof()
            tls = unittest.mock.MagicMock()
            tls.drain = unittest.mock.AsyncMock()
            with self.subTest(after=after), self.assertRaises(PermissionError):
                await livekit_audio.relay_upgrade((reader, None), (upstream, tls), b"sfu.example",
                                                 b"ticket", b"real.token.signature")
            tls.write.assert_not_called()

    async def test_reject_ambiguous_signalling_authority_before_dns(self):
        with patch.object(asyncio.get_running_loop(), "getaddrinfo") as resolve:
            for raw in ("wss://[2606:4700::1]extra", "wss://sfu.example:",
                        "wss://user@sfu.example", "wss://sfu.example/?", "wss://127.0.0.1",
                        "ws://127.0.0.1/rtc", "ws://127.0.0.1#/path", "https://sfu.example"):
                with self.subTest(raw=raw), self.assertRaises((PermissionError, ValueError)):
                    await livekit_audio.endpoint(raw)
            resolve.assert_not_called()

    async def test_mixed_dns_and_pin(self):
        loop = asyncio.get_running_loop()
        def record(ip):
            return (None, None, None, None, (ip, 443))
        for bad in ("10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1",
                    "fd00::1", "::ffff:127.0.0.1", "ff02::1", "2002:7f00:1::"):
            with patch.object(loop, "getaddrinfo", return_value=[record("1.1.1.1"), record(bad)]):
                with self.assertRaises(PermissionError):
                    await livekit_audio.endpoint("wss://sfu.example")
        with patch.object(loop, "getaddrinfo", return_value=[record("1.1.1.1")]):
            self.assertEqual(await livekit_audio.endpoint("wss://sfu.example:7443"),
                             "wss://1.1.1.1:7443")


if __name__ == "__main__":
    unittest.main()

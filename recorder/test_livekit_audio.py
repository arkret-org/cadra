"""Exercise admission, per-frame permits, cleanup and exact-length delivery."""
import asyncio
import base64
import contextlib
import io
import json
import sys
import types
import unittest
from unittest.mock import patch

if __package__:
    from . import livekit_audio
else:
    import livekit_audio


class ShutdownTests(unittest.IsolatedAsyncioTestCase):
    async def run_worker(self, *, cleanup=1.5, failure=False, denied=None):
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

        async def connect(url, token, options):
            clock.now += 2
            events["track_subscribed"](ns(sid="sid"), ns(sid="sid", kind=1), ns(identity="sender"))

        async def disconnect():
            clock.now += 1

        async def stream(track, **kwargs):
            self.assertEqual(kwargs["frame_size_ms"], 100)
            for _ in range(300):
                clock.now += .1
                yield ns(frame=ns(data=memoryview(b"x" * 9600)))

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
                if failure or cleanup >= 12 or denied is not None:
                    self.assertNotIn(b"PCM_BYTES=", data)
        self.assertAlmostEqual(disposed[0], 133)
        return data

    async def test_full_duration_and_native_release_before_output(self):
        requests, audio = (await self.run_worker()).split(b"PCM_BYTES=2880000\n")
        self.assertEqual(len(requests.splitlines()), 302)
        self.assertEqual(json.loads(requests.splitlines()[-1])[-2:], [301, 1440000])
        self.assertEqual(audio, b"x" * 2880000)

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

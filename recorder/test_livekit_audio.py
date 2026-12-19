"""Single-use recorder must not export PCM until native cleanup succeeds."""
import asyncio
import contextlib
import io
import json
import sys
import time
import types
import unittest
from unittest.mock import patch

if __package__:
    from . import livekit_audio
else:
    import livekit_audio


class ShutdownTests(unittest.IsolatedAsyncioTestCase):
    async def run_worker(self, failure=None, expire=False):
        output = io.StringIO()
        loop = asyncio.get_running_loop()
        lease = {"until": time.time() + 60}
        released = []

        async def connect(_, __):
            return None

        async def record(current, _):
            if expire:
                current["until"] = time.time() - 1
            return "test", time.monotonic() + 60

        def dispose():
            released.append(output.getvalue())
            if failure:
                raise failure

        rtc = types.ModuleType("livekit.rtc")
        ffi = types.SimpleNamespace(FfiClient=types.SimpleNamespace(instance=types.SimpleNamespace(_dispose=dispose)))
        modules = {"livekit": types.SimpleNamespace(rtc=rtc), "livekit.rtc": rtc,
                   "livekit.rtc._ffi_client": ffi}
        reader = asyncio.StreamReader()
        reader.feed_data(json.dumps(lease).encode() + b"\n")
        reader.feed_eof()
        with (patch.dict(sys.modules, modules), patch.object(loop, "connect_read_pipe", connect),
              patch.object(asyncio, "StreamReader", return_value=reader),
              patch.object(livekit_audio, "record", record), contextlib.redirect_stdout(output)):
            try:
                await livekit_audio.main()
            finally:
                self.assertEqual(released, ["ARMED\n"])
                if failure or expire:
                    self.assertEqual(output.getvalue(), "ARMED\n")
        return output.getvalue()

    async def test_release_before_output(self):
        self.assertEqual(await self.run_worker(), "ARMED\nPCM=test\n")

    async def test_native_failure_suppresses_audio(self):
        with self.assertRaises(RuntimeError):
            await self.run_worker(RuntimeError("disconnect failed"))

    async def test_lease_expired_at_release(self):
        with self.assertRaises(PermissionError):
            await self.run_worker(expire=True)


if __name__ == "__main__":
    unittest.main()

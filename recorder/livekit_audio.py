"""Cadra single-track worker. Only a trusted local issuer may own its pipes.

A lease is delivered on the inherited pipe, never over a public endpoint.
The issuer must fence the exact Start, service assignment, current media
permission and key epoch, and close the channel on loss of authority.
"""
import asyncio
import base64
import json
import os
import sys
import time
from urllib.parse import urlsplit



def require(value):
    if not value:
        raise PermissionError("media lease rejected")


def validate(lease, now):
    for field in ("cut", "start", "service", "room", "issuer", "participant",
                  "publisher", "track", "token", "url"):
        require(isinstance(lease[field], str) and 0 < len(lease[field]) <= 4096)
    url = urlsplit(lease["url"])
    require(url.hostname and not (url.username or url.password or url.query or url.fragment))
    require(url.scheme == "wss" or (url.scheme == "ws" and url.hostname == "127.0.0.1"))
    # The private issuer supplies the token. The SFU verifies its signature.
    header, body, signature = lease["token"].split(".")
    decode = lambda s: json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    require(signature and decode(header)["alg"] == "HS256")
    claims = decode(body)
    require(claims["sub"] == lease["participant"] and claims["iss"] == lease["issuer"])
    require(claims["video"] == {"roomJoin": True, "room": lease["room"],
            "canSubscribe": True, "canPublish": False, "canPublishData": False,
            "hidden": False, "recorder": False})
    require(set(claims) == {"sub", "iss", "iat", "nbf", "exp", "video"})
    require(all(type(claims[field]) is int for field in ("iat", "exp", "nbf")))
    require(type(lease["until"]) is int and claims["exp"] == lease["until"])
    require(all(type(value) is bool for key, value in claims["video"].items() if key != "room"))
    require(claims["nbf"] == claims["iat"] <= now < claims["exp"] <= lease["until"])
    require(claims["exp"] - claims["iat"] <= 30)
    require(type(lease["samples"]) is int and 480 <= lease["samples"] <= 48000 * 30)
    return claims["exp"] - now


async def record(lease, reader):
    from livekit import rtc
    remaining = validate(lease, time.time())
    end = time.monotonic() + remaining
    sequence = 0

    async def check(count):
        nonlocal sequence
        require(time.monotonic() < end)
        print(json.dumps([lease["cut"], lease["start"], lease["service"], sequence, count]), flush=True)
        require(await reader.readline() == f"allow {sequence}\n".encode())
        require(time.monotonic() < end and time.time() < lease["until"])
        sequence += 1

    room = rtc.Room()
    selected = asyncio.get_running_loop().create_future()
    invalid = False
    owner = asyncio.current_task()

    def invalidate():
        nonlocal invalid
        if not invalid:
            invalid = True
            owner.cancel()

    def matches(publication, participant):
        return (participant.identity == lease["publisher"] and publication.sid == lease["track"]
                and publication.kind == rtc.TrackKind.KIND_AUDIO)

    @room.on("track_published")
    def published(publication, participant):
        if matches(publication, participant):
            publication.set_subscribed(True)

    @room.on("track_subscribed")
    def subscribed(track, publication, participant):
        if selected.done() or not matches(publication, participant) or track.sid != lease["track"]:
            invalidate()
            return
        selected.set_result(track)

    @room.on("track_unsubscribed")
    def lost(track, publication, participant):
        if matches(publication, participant):
            invalidate()

    @room.on("reconnecting")
    def reconnecting():
        invalidate()

    audio = bytearray()
    try:
        async with asyncio.timeout(remaining):
            await check(0)
            try:
                await room.connect(lease["url"], lease["token"], options=rtc.RoomOptions(auto_subscribe=False))
            except rtc.ConnectError as error:
                print("RTC_SUBSCRIBER_CONNECT", connect_reason(error), file=sys.stderr, flush=True)
                raise
            require(room.name == lease["room"] and room.local_participant.identity == lease["participant"])
            for participant in room.remote_participants.values():
                for publication in participant.track_publications.values():
                    published(publication, participant)
            track = await selected
            # Bound the number of synchronous lease round trips on longer
            # tracks. Each frame still needs authorization before buffering.
            stream = rtc.AudioStream(track, sample_rate=48000, num_channels=1,
                                     capacity=2,
                                     frame_size_ms=100 if lease["samples"] >= 48000 else 10)
            try:
                async for packet in stream:
                    await check(len(audio) // 2)
                    require(not invalid and track.sid == lease["track"])
                    audio.extend(packet.frame.data.cast("B")[:lease["samples"] * 2 - len(audio)])
                    if len(audio) == lease["samples"] * 2:
                        break
            finally:
                await stream.aclose()
            require(len(audio) == lease["samples"] * 2)
            await check(lease["samples"])
            result = base64.urlsafe_b64encode(audio).rstrip(b"=").decode()
            require(not invalid and time.monotonic() < end and time.time() < lease["until"])
            return result, end
    finally:
        audio[:] = bytes(len(audio))
        room.off("reconnecting", reconnecting)
        room.off("track_unsubscribed", lost)
        room.off("track_subscribed", subscribed)
        room.off("track_published", published)
        await asyncio.wait_for(room.disconnect(), 3)


def connect_reason(error):
    # SDK 1.x provides a free-form native message. Never log its contents.
    message = getattr(error, "message", "").lower()
    for marker, category in (("internal server error", "server"), ("unauthorized", "authorization"),
                             ("forbidden", "authorization"), ("refused", "refused"),
                             ("reset", "reset"), ("timed out", "timeout"), ("timeout", "timeout"),
                             ("ice failed", "ice"), ("signaling", "signaling")):
        if marker in message:
            return category
    return "unknown"


async def main():
    import livekit.rtc  # Load native dependencies before the authorization window.
    reader = asyncio.StreamReader(limit=16384)
    loop = asyncio.get_running_loop()
    if os.name == "nt":
        # Windows inherited stdin is synchronous. A stalled permit must never
        # block the RTC event loop or keep this single-use process alive.
        import threading

        def forward():
            try:
                while data := os.read(0, 16384):
                    loop.call_soon_threadsafe(reader.feed_data, data)
            except OSError:
                pass
            finally:
                if not loop.is_closed():
                    loop.call_soon_threadsafe(reader.feed_eof)

        threading.Thread(target=forward, daemon=True).start()
    else:
        await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    print("ARMED", flush=True)
    lease = json.loads(await reader.readline())
    try:
        result, end = await record(lease, reader)
    finally:
        # One dedicated RTC process per recording. Finish native callbacks
        # while Python and the event loop can still service foreign threads.
        # The pinned SDK otherwise runs this idempotent hook during atexit.
        from livekit.rtc._ffi_client import FfiClient
        await asyncio.wait_for(asyncio.to_thread(FfiClient.instance._dispose), 3)
    require(time.monotonic() < end and time.time() < lease["until"])
    print("PCM=" + result, flush=True)


if __name__ == "__main__":
    # Keep native RTC diagnostics off the framed control pipe.
    sys.stdout = os.fdopen(os.dup(1), "w")
    with open(os.devnull, "w") as sink:
        os.dup2(sink.fileno(), 1)
    try:
        asyncio.run(main())
    except (Exception, asyncio.CancelledError) as error:
        # Never emit the lease, token, endpoint or untrusted server detail.
        print("RTC_RECORDER_FAILURE", type(error).__name__, file=sys.stderr, flush=True)
        sys.exit(1)

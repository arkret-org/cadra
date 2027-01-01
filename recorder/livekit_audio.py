"""Cadra single-track worker. Only a trusted local issuer may own its pipes.

A lease is delivered on the inherited pipe, never over a public endpoint.
The issuer must fence the exact Start, service assignment, current media
permission and key epoch, and close the channel on loss of authority.
"""
import asyncio
import base64
from contextlib import asynccontextmanager
import ipaddress
import json
import socket
import secrets
import ssl
import os
import sys
import threading
import time
from urllib.parse import urlsplit

# Local safety ceiling. Cotest verifies this against the issuing Station before admission.
MAX_LEASE_SECONDS = 45



def require(value):
    if not value:
        raise PermissionError("media lease rejected")


def public_address(raw):
    address = ipaddress.ip_address(raw)
    if isinstance(address, ipaddress.IPv6Address):
        require(not (address.ipv4_mapped or address.sixtofour or address.teredo or address.scope_id))
        require(address in ipaddress.ip_network("2000::/3"))
    require(address.is_global and not (address.is_multicast or address.is_reserved
            or address.is_loopback or address.is_link_local or address.is_private))
    return address


def signalling_origin(raw):
    require(all(32 < ord(c) < 127 and c not in "\\%?#" for c in raw))
    url = urlsplit(raw)
    require(url.hostname and url.username is None and url.password is None)
    require(url.path in ("", "/") and url.port != 0)
    host = url.hostname
    port = f":{url.port}" if url.port is not None else ""
    authority = f"[{host}]" if ":" in host else host
    require(url.netloc.lower() == authority + port)
    require(url.scheme == "wss" or (url.scheme == "ws" and host == "127.0.0.1"))
    if url.scheme == "wss":
        try:
            ipaddress.ip_address(host)
        except ValueError:
            require(all(c.isalnum() or c in ".-" for c in host))
        else:
            public_address(host)
    return url


async def endpoint(raw):
    url = signalling_origin(raw)
    if url.scheme == "ws":
        return raw
    answers = await asyncio.get_running_loop().getaddrinfo(
        url.hostname, url.port or 443, type=socket.SOCK_STREAM)
    require(answers)
    addresses = [public_address(record[4][0]) for record in answers]
    # The TLS bridge dials a numeric peer and authenticates the original host.
    address = addresses[0]
    host = f"[{address}]" if address.version == 6 else str(address)
    return url._replace(netloc=f"{host}:{url.port or 443}").geturl()


async def copy_socket(reader, writer):
    while block := await reader.read(65536):
        writer.write(block)
        await writer.drain()


def upgrade_fields(lines):
    fields = {}
    for index, line in enumerate(lines[1:], 1):
        name, separator, value = line.partition(b":")
        name = name.lower()
        require(separator and name and name.strip() == name)
        if name not in (b"host", b"authorization", b"connection", b"upgrade"):
            continue
        require(name not in fields)
        fields[name] = (index, value.strip())
    require(b"upgrade" in fields and fields[b"upgrade"][1].lower() == b"websocket")
    require(b"connection" in fields)
    options = [value.strip() for value in fields[b"connection"][1].lower().split(b",")]
    require(b"upgrade" in options and b"close" not in options)
    return fields


async def relay_upgrade(local, peer, authority, ticket, token):
    """Forward only the pinned SDK's WebSocket join, never redirects or validation HTTP."""
    reader, writer = local
    upstream, tls = peer
    request = await reader.readuntil(b"\r\n\r\n")
    lines = request[:-4].split(b"\r\n")
    parts = lines[0].split(b" ")
    require(len(parts) == 3 and parts[0] == b"GET" and parts[2] == b"HTTP/1.1")
    require(parts[1].partition(b"?")[0] in (b"/rtc", b"/rtc/v1"))
    fields = upgrade_fields(lines)
    require(b"host" in fields and b"authorization" in fields and request.count(ticket) == 1)
    require(fields[b"authorization"][1] == b"Bearer " + ticket)
    lines[fields[b"host"][0]] = b"Host: " + authority
    lines[fields[b"authorization"][0]] = b"Authorization: Bearer " + token
    tls.write(b"\r\n".join(lines) + b"\r\n\r\n")
    await tls.drain()
    response = await upstream.readuntil(b"\r\n\r\n")
    require(response.startswith(b"HTTP/1.1 101 "))
    upgrade_fields(response[:-4].split(b"\r\n"))
    writer.write(response)
    await writer.drain()
    tasks = [asyncio.create_task(copy_socket(reader, tls)),
             asyncio.create_task(copy_socket(upstream, writer))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@asynccontextmanager
async def signalling(raw, token):
    origin = signalling_origin(raw)
    if origin.scheme == "ws":
        yield raw, token
        return
    target = await endpoint(raw)

    # Treat literal IPs like DNS names: only a placeholder reaches the native
    # transport, and TLS verifies the DNS or IP SAN before sending the token.
    require(all(c.isascii() and (c.isalnum() or c in "._-") for c in token))
    ticket = secrets.token_urlsafe(32)
    peer = urlsplit(target)
    context = ssl.create_default_context()
    context.hostname_checks_common_name = False
    context.set_alpn_protocols(["http/1.1"])
    clients = set()
    claimed = False

    async def handle(reader, writer):
        nonlocal claimed
        task = asyncio.current_task()
        clients.add(task)
        tls = None
        try:
            require(not claimed)
            claimed = True
            upstream, tls = await asyncio.open_connection(
                peer.hostname, peer.port, ssl=context, server_hostname=origin.hostname,
                ssl_handshake_timeout=5, ssl_shutdown_timeout=2)
            await relay_upgrade((reader, writer), (upstream, tls), origin.netloc.encode("ascii"),
                                ticket.encode("ascii"), token.encode("ascii"))
        except (OSError, ValueError, EOFError, asyncio.LimitOverrunError):
            pass  # Do not log headers, tokens, DNS or native errors.
        finally:
            if tls is not None:
                tls.close()
            writer.close()
            clients.discard(task)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}", ticket
    finally:
        server.close()
        await server.wait_closed()
        active = list(clients)
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)


def validate(lease, now):
    for field in ("cut", "start", "service", "room", "issuer", "participant",
                  "publisher", "track", "token", "url"):
        require(isinstance(lease[field], str) and 0 < len(lease[field]) <= 4096)
    signalling_origin(lease["url"])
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
    require(claims["exp"] - claims["iat"] <= MAX_LEASE_SECONDS)
    require(type(lease["samples"]) is int and 480 <= lease["samples"] <= 48000 * 30)
    remaining = claims["exp"] - now
    # Allow two 3 s cleanup calls and at least 2 s for setup and permits.
    require(remaining >= lease["samples"] / 48000 + 8)
    return remaining


class SelectedTrackLost(PermissionError):
    """The selected RTC publication was withdrawn."""


class AudioOverflow(PermissionError):
    """Pending frame budget exhausted."""


@asynccontextmanager
async def frames(stream, frame_ms):
    # LiveKit 1.2 RingQueue silently evicts its oldest frame at capacity.
    # Drain its non-evicting stream even while a permit is outstanding. The
    # local queue has a hard limit, and overflow invalidates the whole take.
    pending = asyncio.Queue(maxsize=5)
    owner = asyncio.current_task()
    failed = False

    async def pump():
        nonlocal failed
        try:
            async for packet in stream:
                frame = packet.frame
                require(frame.sample_rate == 48000 and frame.num_channels == 1
                        and frame.samples_per_channel == frame_ms * 48
                        and frame.data.nbytes == frame_ms * 96)
                pending.put_nowait(frame)
            pending.put_nowait(None)
        except Exception as exc:
            failed = AudioOverflow if isinstance(exc, asyncio.QueueFull) else PermissionError
            owner.cancel()

    task = asyncio.create_task(pump())
    try:
        yield pending
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await stream.aclose()
        if failed:
            raise failed("audio stream rejected")


async def record(lease, reader, audio):
    async with asyncio.timeout(validate(lease, time.time())):
        async with signalling(lease["url"], lease["token"]) as (target, ticket):
            return await capture(lease, reader, audio, target, ticket)


async def capture(lease, reader, audio, target, ticket):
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
    withdrawn = False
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

    def withdraw():
        nonlocal withdrawn
        withdrawn = True
        invalidate()

    # LiveKit can remove a participant or publication before it delivers
    # track_unsubscribed. In that order no unsubscribe callback is emitted.
    @room.on("participant_disconnected")
    def departed(participant):
        if participant.identity == lease["publisher"]:
            withdraw()

    @room.on("track_unpublished")
    def unpublished(publication, participant):
        if matches(publication, participant):
            withdraw()

    @room.on("track_unsubscribed")
    def lost(track, publication, participant):
        unpublished(publication, participant)

    @room.on("disconnected")
    @room.on("reconnecting")
    def disconnected(reason=None):
        invalidate()

    try:
        async with asyncio.timeout(remaining):
            await check(0)
            validate(lease, time.time())
            try:
                await room.connect(target, ticket, options=rtc.RoomOptions(auto_subscribe=False))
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
            frame_ms = 100 if lease["samples"] >= 48000 else 10
            stream = rtc.AudioStream(track, sample_rate=48000, num_channels=1,
                                     capacity=0, frame_size_ms=frame_ms)
            async with frames(stream, frame_ms) as pending:
                while len(audio) < lease["samples"] * 2:
                    frame = await pending.get()
                    require(frame is not None)
                    await check(len(audio) // 2)
                    require(not invalid and track.sid == lease["track"])
                    audio.extend(frame.data.cast("B")[:lease["samples"] * 2 - len(audio)])
            require(len(audio) == lease["samples"] * 2)

            require(not invalid and time.monotonic() < end and time.time() < lease["until"])
            return check, end
    except asyncio.CancelledError:
        if withdrawn:
            raise SelectedTrackLost("track withdrawn") from None
        raise
    finally:
        room.off("disconnected", disconnected)
        room.off("reconnecting", disconnected)
        room.off("participant_disconnected", departed)
        room.off("track_unpublished", unpublished)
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
    print(f"ARMED {MAX_LEASE_SECONDS}", flush=True)
    lease = json.loads(await reader.readline())
    # wait_for cannot terminate a stuck native thread or a blocked stdout.
    watchdog = threading.Timer(validate(lease, time.time()), os._exit, args=(124,))
    watchdog.daemon = True
    watchdog.start()
    await export(lease, reader)


async def export(lease, reader):
    audio = bytearray()
    try:
        try:
            check, end = await record(lease, reader, audio)
        finally:
            from livekit.rtc._ffi_client import FfiClient
            await asyncio.wait_for(asyncio.to_thread(FfiClient.instance._dispose), 3)
        # Require a fresh release permit after disconnect and native cleanup.
        async with asyncio.timeout(end - time.monotonic()):
            await check(lease["samples"])
        def active():
            require(time.monotonic() < end and time.time() < lease["until"])
        # Raw s16le, exactly two bytes per sample. A partial frame or
        # unsuccessful process exit must be discarded by the controller.
        active()
        output = sys.stdout.buffer
        output.write(f"PCM_BYTES={len(audio)}\n".encode())
        for offset in range(0, len(audio), 32768):
            active()
            output.write(memoryview(audio)[offset:offset + 32768])
        output.flush()
        active()
    finally:
        audio[:] = bytes(len(audio))


if __name__ == "__main__":
    for variable in list(os.environ):
        if variable.lower() in ("all_proxy", "http_proxy", "https_proxy"):
            del os.environ[variable]
    # Keep native RTC diagnostics off the framed control pipe.
    sys.stdout = os.fdopen(os.dup(1), "w", newline="\n")
    with open(os.devnull, "w") as sink:
        os.dup2(sink.fileno(), 1)
    try:
        asyncio.run(main())
    except (Exception, asyncio.CancelledError) as error:
        # Never emit the lease, token, endpoint or untrusted server detail.
        print("RTC_RECORDER_FAILURE", type(error).__name__, file=sys.stderr, flush=True)
        sys.exit(3 if isinstance(error, SelectedTrackLost) else 4 if isinstance(error, AudioOverflow) else 1)

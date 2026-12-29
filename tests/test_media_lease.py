"""Local admission checks only. LiveKit performs token signature verification."""
import base64
import json
import unittest

from recorder.livekit_audio import validate


def encode(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.claims = dict(sub="listener", iss="issuer", iat=100, nbf=100, exp=130,
                           video=dict(room="room", roomJoin=True, canSubscribe=True,
                                      canPublish=False, canPublishData=False,
                                      hidden=False, recorder=False))
        self.lease = dict(cut="c", start="s", service="m", room="room", issuer="issuer",
                          participant="listener", publisher="sender", track="sid",
                          url="wss://sfu.example", until=130, samples=12000)

    def check(self, now=100):
        self.lease["token"] = encode({"alg": "HS256"}) + "." + encode(self.claims) + ".fixture"
        return validate(self.lease, now)

    def test_half_open_window(self):
        self.assertEqual(self.check(121.75), 8.25)
        for now in (99, 121.751, 129, 130, 131):
            with self.assertRaises(PermissionError):
                self.check(now)

    def test_full_track_reserves_cleanup(self):
        self.lease["samples"] = 48000 * 30
        for lifetime in (30, 37, 46):
            self.claims["exp"] = self.lease["until"] = 100 + lifetime
            with self.assertRaises(PermissionError):
                self.check()
        self.claims["exp"] = self.lease["until"] = 145
        self.assertEqual(self.check(107), 38)

    def test_no_broader_grant(self):
        for field in ("canPublish", "canPublishData", "hidden", "recorder", "roomAdmin"):
            with self.subTest(field=field), self.assertRaises(PermissionError):
                self.claims["video"][field] = True
                self.check()
            self.claims["video"][field] = False

    def test_mismatched_issuer_scope_or_expiry(self):
        for field, value in (("issuer", "other"), ("room", "other"), ("participant", "other"),
                             ("until", 131), ("track", ""), ("url", "ws://sfu.example")):
            previous, self.lease[field] = self.lease[field], value
            with self.subTest(field=field), self.assertRaises(PermissionError):
                self.check()
            self.lease[field] = previous

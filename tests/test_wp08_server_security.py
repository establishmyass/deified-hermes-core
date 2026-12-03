"""Comprehensive G-API-1 & G-RBAC-1 security and integration tests for core/server/."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tarfile
from pathlib import Path
from typing import Any

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from core.server import ServerConfig, create_app
from core.server.auth import b64url_encode, compute_totp, encrypt_totp_secret

PWA_ORIGIN = "https://agent.example.invalid"
APPROVAL_ORIGIN = "https://approve.example.invalid"
OWNER_TOTP_RAW = b"12345678901234567890"
MEMBER_TOTP_RAW = b"abcdefghijklmnopqrst"
VIEWER_TOTP_RAW = b"zyxwvutsrqponmlkjihg"
MP3_BYTES = b"ID3\x04\x00\x00\x00\x00\x00\x00" + b"\x00" * 64


class _FakeClock:
    def __init__(self, start: float = 1_700_000_010.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeVPSClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any], str]] = []

    def invoke(
        self,
        method: str,
        params: dict[str, Any],
        *,
        actor_user_id: str,
        actor_role: str,
        workspace_id: str,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        self.calls.append((method, params, actor_role))
        if method == "host.metrics":
            return {"cpu_pct": 12.5, "mem_used_mb": 512}
        if method == "host.exec" and not approval_id:
            return {
                "status": "approval_required",
                "approval_id": "appr_test_123",
                "action_hash": "a" * 64,
                "expires_at": "2026-11-29T00:02:00Z",
                "summary": '{"method":"host.exec","params":{"argv":["uptime"]}}',
            }
        return {"status": "ok", "output": "done"}


class _FakeAudioProvider:
    def __init__(self, *, fail_with_secret: str | None = None) -> None:
        self.fail_with_secret = fail_with_secret

    def transcribe(self, path: str) -> dict[str, Any]:
        if self.fail_with_secret:
            raise RuntimeError(f"Upstream 502 with Authorization: Bearer {self.fail_with_secret}")
        return {"success": True, "transcript": f"heard {os.path.getsize(path)} bytes"}

    def synthesize(self, text: str, **kwargs: Any) -> bytes:
        if self.fail_with_secret:
            raise RuntimeError(f"TTS error api_key={self.fail_with_secret}")
        return MP3_BYTES


@pytest.fixture
def env(tmp_path: Path):
    clock = _FakeClock()
    master_key = Fernet.generate_key()
    passkey = ec.generate_private_key(ec.SECP256R1())
    pub_der = passkey.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    cred_id = b64url_encode(b"owner-passkey-1")
    vps = _FakeVPSClient()
    audio = _FakeAudioProvider()
    agent_calls: list[str] = []

    def fake_agent_runner(state, *, workspace_id, session_id, user_id, history, interrupt):
        last_text = history[-1].content_text if history else ""
        agent_calls.append(last_text)
        return (
            f"ack:{last_text}",
            {
                "provider_id": "ep1",
                "model": "claude-sonnet-4-6",
                "wire_style": "anthropic",
                "input_tokens": 120,
                "output_tokens": 30,
                "estimated_cost_usd": 0.002,
            },
        )

    config = ServerConfig(
        data_root=tmp_path / "data",
        allowed_origins=(PWA_ORIGIN,),
        broker_approval_origin=APPROVAL_ORIGIN,
        rp_id="agent.example.invalid",
        master_key=master_key,
        secure_cookies=True,
        max_audio_bytes=4096,
        max_upload_bytes=4096,
    )
    app = create_app(
        config,
        vps_client=vps,
        asr_provider=audio,
        tts_provider=audio,
        agent_runner=fake_agent_runner,
        clock=clock,
    )
    state = app.state.server
    with state.db_lock:
        owner = state.users.create_user(
            username="alice_owner",
            display_name="Alice Owner",
            role="owner",
            auth_credentials_json=json.dumps({
                "webauthn": [{"credential_id": cred_id, "public_key": base64.b64encode(pub_der).decode("ascii")}]
            }),
            totp_secret_enc=encrypt_totp_secret(master_key, base64.b32encode(OWNER_TOTP_RAW).decode("ascii")),
        )
        member = state.users.create_user(
            username="bob_member",
            display_name="Bob Member",
            role="member",
            totp_secret_enc=encrypt_totp_secret(master_key, base64.b32encode(MEMBER_TOTP_RAW).decode("ascii")),
        )
        viewer = state.users.create_user(
            username="eve_viewer",
            display_name="Eve Viewer",
            role="viewer",
            totp_secret_enc=encrypt_totp_secret(master_key, base64.b32encode(VIEWER_TOTP_RAW).decode("ascii")),
        )
    return {
        "app": app,
        "state": state,
        "clock": clock,
        "owner": owner,
        "member": member,
        "viewer": viewer,
        "passkey": passkey,
        "cred_id": cred_id,
        "vps": vps,
        "audio": audio,
        "agent_calls": agent_calls,
    }


def _login_client(app, username: str, secret_raw: bytes, clock: _FakeClock) -> TestClient:
    client = TestClient(app, base_url=PWA_ORIGIN)
    code = compute_totp(secret_raw, int(clock()) // 30)
    res = client.post(
        "/api/auth/totp/verify",
        json={"username": username, "code": code},
        headers={"Origin": PWA_ORIGIN},
    )
    assert res.status_code == 200, res.text
    return client


def test_config_rejects_shared_approval_origin(tmp_path: Path):
    with pytest.raises(ValueError, match="dedicated origin"):
        ServerConfig(
            data_root=tmp_path,
            allowed_origins=(PWA_ORIGIN,),
            broker_approval_origin=PWA_ORIGIN,
            rp_id="agent.example.invalid",
        )
    with pytest.raises(ValueError, match="dedicated origin"):
        ServerConfig(
            data_root=tmp_path,
            allowed_origins=(PWA_ORIGIN,),
            broker_approval_origin="https://agent.example.invalid:8443",
            rp_id="agent.example.invalid",
        )


def test_default_deny_unauthenticated_and_security_headers(env):
    with TestClient(env["app"], base_url=PWA_ORIGIN) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.headers["x-content-type-options"] == "nosniff"
        assert health.headers["referrer-policy"] == "no-referrer"
        assert health.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in health.headers["content-security-policy"]
        assert "max-age=" in health.headers["strict-transport-security"]
        assert health.headers["cache-control"] == "no-store"

        for method, path in [
            ("GET", "/api/auth/me"),
            ("GET", "/api/workspaces"),
            ("GET", "/api/providers"),
            ("GET", "/api/provider-groups"),
            ("GET", "/api/vps/status"),
            ("GET", "/api/usage/summary"),
            ("GET", "/api/audit"),
            ("GET", "/api/users"),
            ("POST", "/api/ws/ticket"),
            ("POST", "/api/audio/speak"),
            ("POST", "/api/vps/action"),
        ]:
            resp = client.request(method, path, headers={"Origin": PWA_ORIGIN})
            assert resp.status_code == 401, (method, path, resp.status_code, resp.text)


def test_cookie_flags_csrf_totp_replay_lockout_and_webauthn(env):
    clock: _FakeClock = env["clock"]
    with TestClient(env["app"], base_url=PWA_ORIGIN) as client:
        code = compute_totp(OWNER_TOTP_RAW, int(clock()) // 30)
        res = client.post(
            "/api/auth/totp/verify",
            json={"username": "alice_owner", "code": code},
            headers={"Origin": PWA_ORIGIN},
        )
        assert res.status_code == 200
        set_cookie = res.headers["set-cookie"]
        assert "__Host-deify-session=" in set_cookie
        assert "HttpOnly" in set_cookie
        assert "Secure" in set_cookie
        assert "SameSite=strict" in set_cookie.lower() or "samesite=strict" in set_cookie.lower()

        # CSRF: mismatched Origin or missing Origin blocked even with valid session cookie
        csrf_bad = client.post(
            "/api/workspaces",
            json={"slug": "csrf-test", "name": "CSRF", "kind": "personal"},
            headers={"Origin": "https://evil.example"},
        )
        assert csrf_bad.status_code == 403
        csrf_missing = client.post(
            "/api/workspaces",
            json={"slug": "csrf-test", "name": "CSRF", "kind": "personal"},
        )
        assert csrf_missing.status_code == 403

        # Reusing exact same TOTP step fails (replay protection)
        replay = client.post(
            "/api/auth/totp/verify",
            json={"username": "alice_owner", "code": code},
            headers={"Origin": PWA_ORIGIN},
        )
        assert replay.status_code == 401

        # 4 more bad codes (5 total failures) trigger 429 lockout
        statuses = [
            client.post(
                "/api/auth/totp/verify",
                json={"username": "alice_owner", "code": "000000"},
                headers={"Origin": PWA_ORIGIN},
            ).status_code
            for _ in range(4)
        ]
        assert statuses == [401, 401, 401, 429]

        # Real WebAuthn ES256 passkey login works cleanly
        begin = client.post(
            "/api/auth/webauthn/begin",
            json={"username": "alice_owner"},
            headers={"Origin": PWA_ORIGIN},
        )
        assert begin.status_code == 200
        opts = begin.json()
        client_data = json.dumps({
            "type": "webauthn.get",
            "challenge": opts["challenge"],
            "origin": PWA_ORIGIN,
        }).encode("utf-8")
        auth_data = hashlib.sha256(b"agent.example.invalid").digest() + b"\x05\x00\x00\x00\x01"
        sig = env["passkey"].sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        assertion = {
            "id": env["cred_id"],
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(client_data),
                "authenticatorData": b64url_encode(auth_data),
                "signature": b64url_encode(sig),
            },
        }
        fin = client.post(
            "/api/auth/webauthn/finish",
            json={"username": "alice_owner", "assertion": assertion},
            headers={"Origin": PWA_ORIGIN},
        )
        assert fin.status_code == 200
        assert fin.json()["user"]["username"] == "alice_owner"
        # Replaying the exact same WebAuthn assertion fails
        fin_replay = client.post(
            "/api/auth/webauthn/finish",
            json={"username": "alice_owner", "assertion": assertion},
            headers={"Origin": PWA_ORIGIN},
        )
        assert fin_replay.status_code == 401


def test_rbac_providers_vps_files_export_and_wipe(env):
    clock: _FakeClock = env["clock"]
    owner_c = _login_client(env["app"], "alice_owner", OWNER_TOTP_RAW, clock)
    member_c = _login_client(env["app"], "bob_member", MEMBER_TOTP_RAW, clock)
    viewer_c = _login_client(env["app"], "eve_viewer", VIEWER_TOTP_RAW, clock)
    hdr = {"Origin": PWA_ORIGIN}

    # Owner creates a team workspace & adds member (editor) and viewer (viewer)
    ws_res = owner_c.post(
        "/api/workspaces",
        json={"slug": "eng-alpha", "name": "Engagement Alpha", "kind": "engagement"},
        headers=hdr,
    )
    assert ws_res.status_code == 201
    ws_id = ws_res.json()["workspace"]["id"]

    # Viewer cannot create workspace, cannot access non-member workspace
    assert viewer_c.post("/api/workspaces", json={"slug": "v1", "name": "V", "kind": "personal"}, headers=hdr).status_code == 403
    assert member_c.get(f"/api/workspaces/{ws_id}").status_code == 403

    assert owner_c.post(
        f"/api/workspaces/{ws_id}/members",
        json={"user_id": env["member"].id, "workspace_role": "editor"},
        headers=hdr,
    ).status_code == 201
    assert owner_c.post(
        f"/api/workspaces/{ws_id}/members",
        json={"user_id": env["viewer"].id, "workspace_role": "viewer"},
        headers=hdr,
    ).status_code == 201

    # Member & Viewer cannot mutate providers, groups, users, global audit, or Tier 1/2 VPS
    for client_non_owner in (member_c, viewer_c):
        assert client_non_owner.get("/api/providers").status_code == 403
        assert client_non_owner.post(
            "/api/providers",
            json={
                "id": "p1", "name": "P1", "wire_style": "openai_chat",
                "base_url": "https://api.example.invalid", "default_model": "m1",
            },
            headers=hdr,
        ).status_code == 403
        assert client_non_owner.get("/api/users").status_code == 403
        assert client_non_owner.get("/api/audit").status_code == 403
        assert client_non_owner.post(
            "/api/vps/action",
            json={"method": "host.exec", "params": {"argv": ["uptime"]}, "workspace_id": ws_id},
            headers=hdr,
        ).status_code == 403
        assert client_non_owner.post(
            "/api/vps/action",
            json={"method": "systemd.restart", "params": {"unit": "caddy.service"}, "workspace_id": ws_id},
            headers=hdr,
        ).status_code == 403

    # Owner creates provider: raw API key MUST NEVER appear in GET/POST responses
    raw_secret = "sk-live-never-expose-9876"
    p_res = owner_c.post(
        "/api/providers",
        json={
            "id": "anthropic-main",
            "name": "Anthropic Main",
            "wire_style": "anthropic",
            "base_url": "https://api.anthropic.invalid",
            "default_model": "claude-sonnet-4-6",
            "api_key": raw_secret,
            "extra_headers": {"X-Secret-Hdr": "hdr-secret-value"},
        },
        headers=hdr,
    )
    assert p_res.status_code == 201
    assert raw_secret not in p_res.text
    assert "hdr-secret-value" not in p_res.text
    assert p_res.json()["provider"]["api_key_hint"] == "9876"
    assert raw_secret not in owner_c.get("/api/providers").text

    # Owner Tier 2 VPS action returns approval_url pinned to dedicated APPROVAL_ORIGIN
    vps_res = owner_c.post(
        "/api/vps/action",
        json={"method": "host.exec", "params": {"argv": ["uptime"]}, "workspace_id": ws_id},
        headers=hdr,
    )
    assert vps_res.status_code == 200
    vps_body = vps_res.json()["result"]
    assert vps_body["status"] == "approval_required"
    assert vps_body["approval_url"] == f"{APPROVAL_ORIGIN}/broker-auth/challenge/appr_test_123"
    assert PWA_ORIGIN not in vps_body["approval_url"]

    # Files: Viewer cannot upload; Member can upload; path traversal rejected; download ticket is single-use
    assert viewer_c.post(f"/api/workspaces/{ws_id}/files?path=note.txt", content=b"hi", headers=hdr).status_code == 403
    assert member_c.post(f"/api/workspaces/{ws_id}/files?path=../escape.txt", content=b"x", headers=hdr).status_code == 403
    up = member_c.post(f"/api/workspaces/{ws_id}/files?path=notes/target.txt", content=b"scope-data", headers=hdr)
    assert up.status_code == 201
    listed = viewer_c.get(f"/api/workspaces/{ws_id}/files")
    assert listed.status_code == 200
    assert [f["path"] for f in listed.json()["files"]] == ["notes/target.txt"]

    tkt = viewer_c.post(
        f"/api/workspaces/{ws_id}/files/download-ticket",
        json={"path": "notes/target.txt"},
        headers=hdr,
    )
    assert tkt.status_code == 200
    dl_url = tkt.json()["download_url"]
    dl1 = viewer_c.get(dl_url)
    assert dl1.status_code == 200 and dl1.content == b"scope-data"
    assert "attachment;" in dl1.headers["content-disposition"]
    assert dl1.headers["x-content-type-options"] == "nosniff"
    # Replaying single-use download ticket fails
    assert viewer_c.get(dl_url).status_code == 403

    # Export signed .tar.gz
    exp = owner_c.post(f"/api/workspaces/{ws_id}/export", headers=hdr)
    assert exp.status_code == 200
    assert exp.headers["content-type"] == "application/gzip"
    tmp_archive = Path(env["state"].config.data_root) / "downloaded.tar.gz"
    tmp_archive.write_bytes(exp.content)
    assert env["state"].workspaces.verify_workspace_export(tmp_archive, env["state"].config.master_key) is True
    with tarfile.open(tmp_archive, "r:gz") as tf:
        assert "files/notes/target.txt" in tf.getnames()

    # Wipe workspace cleanly
    assert member_c.delete(f"/api/workspaces/{ws_id}?wipe=true", headers=hdr).status_code == 403
    wipe = owner_c.delete(f"/api/workspaces/{ws_id}?wipe=true", headers=hdr)
    assert wipe.status_code == 200 and wipe.json()["wiped"] is True
    assert owner_c.get(f"/api/workspaces/{ws_id}").status_code == 403


def test_ws_tickets_single_use_expiry_origin_viewer_block_and_mention_mode(env):
    clock: _FakeClock = env["clock"]
    owner_c = _login_client(env["app"], "alice_owner", OWNER_TOTP_RAW, clock)
    viewer_c = _login_client(env["app"], "eve_viewer", VIEWER_TOTP_RAW, clock)
    hdr = {"Origin": PWA_ORIGIN}

    ws_id = owner_c.post(
        "/api/workspaces",
        json={"slug": "team-room-ws", "name": "Team Room", "kind": "team"},
        headers=hdr,
    ).json()["workspace"]["id"]
    owner_c.post(
        f"/api/workspaces/{ws_id}/members",
        json={"user_id": env["viewer"].id, "workspace_role": "viewer"},
        headers=hdr,
    )
    sess_id = owner_c.post(
        f"/api/workspaces/{ws_id}/sessions",
        json={"title": "Ops Room", "mode": "team_room", "trigger_mode": "mention"},
        headers=hdr,
    ).json()["session"]["id"]

    # Mint ticket & test bad Origin rejection (note: ticket is NOT consumed before Origin check)
    tkt_res = owner_c.post("/api/ws/ticket", json={"workspace_id": ws_id, "session_id": sess_id}, headers=hdr)
    assert tkt_res.status_code == 200
    ticket = tkt_res.json()["ticket"]

    with pytest.raises(WebSocketDisconnect):
        with owner_c.websocket_connect(f"/api/ws?ticket={ticket}", headers={"Origin": "https://evil.example"}):
            pass

    # Valid WS connect succeeds; immediate replay with same ticket fails
    with owner_c.websocket_connect(f"/api/ws?ticket={ticket}", headers={"Origin": PWA_ORIGIN}) as ws:
        pres = ws.receive_json()
        assert pres["type"] == "presence.update"
        assert pres["members"][0]["username"] == "alice_owner"

        with pytest.raises(WebSocketDisconnect):
            with owner_c.websocket_connect(f"/api/ws?ticket={ticket}", headers={"Origin": PWA_ORIGIN}):
                pass

        # Mention mode: human-to-human message does NOT invoke agent
        ws.send_json({"type": "message.send", "content": "hey team, checking target logs"})
        msg_ev = ws.receive_json()
        assert msg_ev["type"] == "message.committed"
        assert msg_ev["message"]["role"] == "user"
        assert env["agent_calls"] == []

        # Mentioning @agent triggers agent turn + delta + assistant commit + usage ledger
        ws.send_json({"type": "message.send", "content": "@agent summarize findings"})
        u_ev = ws.receive_json()
        delta_ev = ws.receive_json()
        a_ev = ws.receive_json()
        assert u_ev["type"] == "message.committed" and u_ev["message"]["role"] == "user"
        assert delta_ev["type"] == "turn.delta" and "ack:@agent summarize findings" in delta_ev["delta"]
        assert a_ev["type"] == "message.committed" and a_ev["message"]["role"] == "assistant"
        assert env["agent_calls"] == ["@agent summarize findings"]

    # Usage recorded cleanly
    usage = owner_c.get(f"/api/usage/summary?group_by=workspace&workspace_id={ws_id}").json()
    assert usage["items"][0]["total_tokens"] == 150

    # Expired WS ticket (> 30s) fails
    exp_ticket = owner_c.post(
        "/api/ws/ticket", json={"workspace_id": ws_id, "session_id": sess_id}, headers=hdr
    ).json()["ticket"]
    clock.advance(31.0)
    with pytest.raises(WebSocketDisconnect):
        with owner_c.websocket_connect(f"/api/ws?ticket={exp_ticket}", headers={"Origin": PWA_ORIGIN}):
            pass

    # Viewer can connect read-only, but message.send returns 403 error and writes zero rows
    v_ticket = viewer_c.post(
        "/api/ws/ticket", json={"workspace_id": ws_id, "session_id": sess_id}, headers=hdr
    ).json()["ticket"]
    with viewer_c.websocket_connect(f"/api/ws?ticket={v_ticket}", headers={"Origin": PWA_ORIGIN}) as vws:
        assert vws.receive_json()["type"] == "presence.update"
        vws.send_json({"type": "message.send", "content": "@agent run something"})
        err_ev = vws.receive_json()
        assert err_ev["type"] == "error" and err_ev["code"] == 403


def test_audio_relay_limits_magic_bytes_and_secret_scrubbing(env):
    clock: _FakeClock = env["clock"]
    member_c = _login_client(env["app"], "bob_member", MEMBER_TOTP_RAW, clock)
    viewer_c = _login_client(env["app"], "eve_viewer", VIEWER_TOTP_RAW, clock)
    hdr = {"Origin": PWA_ORIGIN, "Content-Type": "audio/mpeg"}

    # Viewer blocked
    assert viewer_c.post("/api/audio/transcribe", content=MP3_BYTES, headers=hdr).status_code == 403

    # Oversized payload rejected 413
    oversized = MP3_BYTES + (b"\x00" * 5000)
    assert member_c.post("/api/audio/transcribe", content=oversized, headers=hdr).status_code == 413

    # Non-audio magic bytes rejected 415
    assert member_c.post("/api/audio/transcribe", content=b"<html>not audio</html>", headers=hdr).status_code == 415

    # Happy path transcribe & speak
    ok_tr = member_c.post("/api/audio/transcribe", content=MP3_BYTES, headers=hdr)
    assert ok_tr.status_code == 200 and ok_tr.json()["format"] == "mp3"
    ok_sp = member_c.post("/api/audio/speak", json={"text": "hello world"}, headers={"Origin": PWA_ORIGIN})
    assert ok_sp.status_code == 200 and ok_sp.content == MP3_BYTES

    # Upstream exception bearing fake API key MUST be completely scrubbed
    fake_secret = "sk-audio-upstream-secret-4242"
    env["audio"].fail_with_secret = fake_secret
    bad_tr = member_c.post("/api/audio/transcribe", content=MP3_BYTES, headers=hdr)
    assert bad_tr.status_code == 502
    assert fake_secret not in bad_tr.text
    assert fake_secret not in str(bad_tr.headers)

    bad_sp = member_c.post("/api/audio/speak", json={"text": "hello"}, headers={"Origin": PWA_ORIGIN})
    assert bad_sp.status_code == 502
    assert fake_secret not in bad_sp.text
    assert fake_secret not in str(bad_sp.headers)


def test_spa_bundle_served_with_security_headers(tmp_path: Path):
    dist_dir = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if not (dist_dir / "index.html").is_file():
        pytest.skip("frontend/dist not built")
    config = ServerConfig(
        data_root=tmp_path / "data",
        allowed_origins=(PWA_ORIGIN,),
        broker_approval_origin=APPROVAL_ORIGIN,
        rp_id="agent.example.invalid",
        static_dir=dist_dir,
    )
    app = create_app(config)
    with TestClient(app, base_url=PWA_ORIGIN) as client:
        root = client.get("/")
        assert root.status_code == 200
        assert "Deified Hermes" in root.text
        assert "frame-ancestors 'none'" in root.headers["content-security-policy"]
        assert root.headers["x-content-type-options"] == "nosniff"
        manifest = client.get("/manifest.webmanifest")
        assert manifest.status_code == 200
        assert manifest.json()["short_name"] == "Hermes"
        missing_api = client.get("/api/nonexistent")
        assert missing_api.status_code == 404
        assert missing_api.json()["detail"] == "Not found"


def test_ws_interrupt_reaches_running_turn_on_same_socket(env):
    clock: _FakeClock = env["clock"]
    owner_c = _login_client(env["app"], "alice_owner", OWNER_TOTP_RAW, clock)
    hdr = {"Origin": PWA_ORIGIN}

    def blocking_runner(state, *, workspace_id, session_id, user_id, history, interrupt):
        return ("stopped" if interrupt.wait(5.0) else "never interrupted"), {}

    env["state"].agent_runner = blocking_runner
    ws_id = owner_c.post(
        "/api/workspaces", json={"slug": "stop-ws", "name": "Stop", "kind": "team"}, headers=hdr
    ).json()["workspace"]["id"]
    sess_id = owner_c.post(
        f"/api/workspaces/{ws_id}/sessions",
        json={"title": "Run", "mode": "solo", "trigger_mode": "always"},
        headers=hdr,
    ).json()["session"]["id"]
    ticket = owner_c.post("/api/ws/ticket", json={"workspace_id": ws_id, "session_id": sess_id}, headers=hdr).json()[
        "ticket"
    ]
    with owner_c.websocket_connect(f"/api/ws?ticket={ticket}", headers={"Origin": PWA_ORIGIN}) as ws:
        assert ws.receive_json()["type"] == "presence.update"
        ws.send_json({"type": "message.send", "content": "long job"})
        assert ws.receive_json()["type"] == "message.committed"
        ws.send_json({"type": "turn.interrupt"})
        delta = ws.receive_json()
        assert delta["type"] == "turn.delta" and delta["delta"] == "stopped"
        assert ws.receive_json()["message"]["role"] == "assistant"

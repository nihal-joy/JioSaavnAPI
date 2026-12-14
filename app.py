import os
import re
import time
from flask import Flask, request, jsonify
import jiosaavn

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET") or os.urandom(32)

ALLOWED_ORIGINS = {
    "https://glattrus.netlify.app",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
}

RATE_LIMIT_MAX = 45
RATE_WINDOW_SEC = 60
_rate_hits = {}


def _clean_text(val, max_len=100):
    if not val:
        return ""
    cleaned = re.sub(r"[\x00-\x1f\x7f<>]", " ", str(val))
    return re.sub(r"\s+", " ", cleaned).strip()[:max_len]


def _is_authorized():
    origin = request.headers.get("Origin", "")
    secret = request.headers.get("X-Glattrus-Key", "")
    expected_secret = os.environ.get("GL_INTERNAL_KEY", "")
    origin_ok = origin in ALLOWED_ORIGINS
    proxy_ok = bool(expected_secret and secret == expected_secret)
    return origin_ok, (origin_ok or proxy_ok)


@app.before_request
def glattrus_security_guard():
    origin = request.headers.get("Origin", "")
    origin_ok, allowed = _is_authorized()

    if request.method == "OPTIONS":
        resp = app.make_response(("", 204 if allowed else 403))
        if origin_ok:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
            resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
        return resp

    if request.method != "GET":
        return jsonify({"status": False, "error": "Method not allowed"}), 405

    if not allowed:
        return jsonify({"status": False, "error": "Forbidden"}), 403

    # Per-IP rate limit (per serverless instance)
    ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "unknown").split(",")[0].strip()
    now = time.time()
    rec = _rate_hits.get(ip)
    if not rec or now > rec["reset"]:
        if len(_rate_hits) > 1000:
            expired = [k for k, v in _rate_hits.items() if now > v["reset"]]
            for k in expired:
                _rate_hits.pop(k, None)
        _rate_hits[ip] = {"count": 1, "reset": now + RATE_WINDOW_SEC}
    else:
        rec["count"] += 1
        if rec["count"] > RATE_LIMIT_MAX:
            resp = jsonify({"status": False, "error": "Too many requests"})
            resp.status_code = 429
            resp.headers["Retry-After"] = str(RATE_WINDOW_SEC)
            return resp


@app.after_request
def glattrus_security_headers(resp):
    origin = request.headers.get("Origin", "")
    if origin in ALLOWED_ORIGINS:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Vary"] = "Origin"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers.setdefault("Cache-Control", "private, max-age=120")
    return resp


@app.route("/")
def home():
    return jsonify({"status": True, "service": "glattrus-audio"}), 200


@app.route("/song/")
def search():
    query = _clean_text(request.args.get("query"), 100)
    if not query:
        return jsonify([]), 200

    lyrics = (request.args.get("lyrics") or "").lower() not in ("", "false", "0")
    songdata = (request.args.get("songdata") or "true").lower() == "true"

    limit = 16
    try:
        raw_lim = request.args.get("limit")
        if raw_lim:
            limit = max(1, min(30, int(raw_lim)))
    except ValueError:
        limit = 16

    try:
        data = jiosaavn.search_for_song(query, lyrics, songdata)
        if isinstance(data, list):
            return jsonify(data[:limit]), 200
        return jsonify(data if data else []), 200
    except Exception:
        # Upstream parse failure returns empty list cleanly instead of HTTP 500
        return jsonify([]), 200


@app.route("/song/get/")
def get_song():
    song_id = _clean_text(request.args.get("id"), 40)
    if not song_id:
        return jsonify({"status": False, "error": "Song ID is required"}), 400

    lyrics = (request.args.get("lyrics") or "").lower() not in ("", "false", "0")
    try:
        resp = jiosaavn.get_song(song_id, lyrics)
        if not resp:
            return jsonify({"status": False, "error": "Invalid Song ID"}), 404
        return jsonify(resp), 200
    except Exception:
        return jsonify({"status": False, "error": "Unable to fetch track"}), 502


@app.route("/playlist/")
def playlist():
    query = _clean_text(request.args.get("query"), 200)
    if not query:
        return jsonify({"status": False, "error": "Query is required"}), 400

    lyrics = (request.args.get("lyrics") or "").lower() not in ("", "false", "0")
    try:
        pl_id = jiosaavn.get_playlist_id(query)
        songs = jiosaavn.get_playlist(pl_id, lyrics)
        return jsonify(songs if songs else []), 200
    except Exception:
        return jsonify([]), 200


@app.route("/album/")
def album():
    query = _clean_text(request.args.get("query"), 200)
    if not query:
        return jsonify({"status": False, "error": "Query is required"}), 400

    lyrics = (request.args.get("lyrics") or "").lower() not in ("", "false", "0")
    try:
        alb_id = jiosaavn.get_album_id(query)
        songs = jiosaavn.get_album(alb_id, lyrics)
        return jsonify(songs if songs else []), 200
    except Exception:
        return jsonify([]), 200


@app.route("/lyrics/")
def lyrics():
    query = _clean_text(request.args.get("query"), 200)
    if not query:
        return jsonify({"status": False, "error": "Query is required"}), 400

    try:
        if "http" in query and "saavn" in query:
            song_id = jiosaavn.get_song_id(query)
            text = jiosaavn.get_lyrics(song_id)
        else:
            text = jiosaavn.get_lyrics(query)
        return jsonify({"status": True, "lyrics": text}), 200
    except Exception:
        return jsonify({"status": False, "error": "Lyrics unavailable"}), 200


@app.route("/result/")
def result():
    query = _clean_text(request.args.get("query"), 200)
    if not query:
        return jsonify([]), 200

    lyrics = (request.args.get("lyrics") or "").lower() not in ("", "false", "0")
    try:
        if "saavn" not in query:
            data = jiosaavn.search_for_song(query, lyrics, True)
            return jsonify(data if data else []), 200
        if "/song/" in query:
            song_id = jiosaavn.get_song_id(query)
            return jsonify(jiosaavn.get_song(song_id, lyrics) or {}), 200
        if "/album/" in query:
            alb_id = jiosaavn.get_album_id(query)
            return jsonify(jiosaavn.get_album(alb_id, lyrics) or []), 200
        if "/playlist/" in query or "/featured/" in query:
            pl_id = jiosaavn.get_playlist_id(query)
            return jsonify(jiosaavn.get_playlist(pl_id, lyrics) or []), 200
        return jsonify([]), 200
    except Exception:
        return jsonify([]), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5100, debug=False, threaded=True)

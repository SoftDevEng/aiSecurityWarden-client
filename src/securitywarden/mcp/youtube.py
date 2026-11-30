"""YouTube connector: an AI agent manages a YouTube channel, and every change goes through aiSecurityWarden.

Secrets (in the token's aiSecurityWarden project): YOUTUBE_CLIENT_ID, YOUTUBE_CLIENT_SECRET (the user's own Google
Cloud OAuth client, the same kind Gmail uses; it may be the same client) and YOUTUBE_REFRESH_TOKEN (from the
website's Connect YouTube, or ``sw-mcp login youtube``). No Google password.

Actions and their risk (the token's rules in aiSecurityWarden decide what asks a person):

    youtube.read.channel / .videos / .video / .playlists      low     reading the channel
    youtube.read.comments / .captions / .caption / .analytics low     comments, caption text, YouTube Analytics
    youtube.playlist.add                                       low     add a video to a playlist (a window may cover it)
    youtube.update, youtube.thumbnail                          medium  title, description, tags, category; thumbnail
    youtube.playlist.create, youtube.playlist.remove           medium
    youtube.comment.reply, youtube.comment.moderate            medium  public replies; hold, publish or reject
                                                                        (banning the author makes it high)
    youtube.upload                                             medium  always uploaded as private
    youtube.caption.upload                                     medium  add or replace a caption track
    youtube.publish, youtube.delete                            high    always one approval each

Uploads: videos uploaded through the API from a Google Cloud project that hasn't passed YouTube's API compliance
audit are locked as private by YouTube and can't be made public, even in YouTube Studio. With an unaudited project
the user uploads in Studio as private, and the agent does the rest (details, thumbnail, playlists, publish).

Files (videos, thumbnails) come only from the aiSecurityWarden outbox folder (and folders the user lists in
SW_ATTACHMENT_FOLDERS), the same rules as Gmail attachments. A file's name, size and SHA-256 are part of what a
person approves, and the file is checked again when the action runs.

Everything read from YouTube (titles, descriptions, comments, captions) goes back to the AI marked as untrusted data.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import uuid
from typing import Any

import httpx

from . import mailfiles
from .framework import Connector, Plan, Summary, ToolError, tool, untrusted
from .gmail import (
    TOKEN_URL,
    _json,
    _oauth_client,
    _store_refresh_token,
    loopback_signin,
)

API = "https://youtube.googleapis.com/youtube/v3"
UPLOAD = "https://youtube.googleapis.com/upload/youtube/v3"
UPLOAD_HOSTS = ("youtube.googleapis.com", "www.googleapis.com")   # where Google may send the upload session
ANALYTICS = "https://youtubeanalytics.googleapis.com/v2/reports"
YOUTUBE_SCOPE = "https://www.googleapis.com/auth/youtube.force-ssl"     # manage videos, playlists, comments, captions
ANALYTICS_SCOPE = "https://www.googleapis.com/auth/yt-analytics.readonly"
SCOPES = (YOUTUBE_SCOPE, ANALYTICS_SCOPE)
AUDIT_FORM = "https://support.google.com/youtube/contact/yt_api_form"

VIDEO_RE = re.compile(r"^[A-Za-z0-9_-]{11}$")
LIST_RE = re.compile(r"^[A-Za-z0-9_-]{10,64}$")
ITEM_RE = re.compile(r"^[A-Za-z0-9_-]{10,128}$")
COMMENT_RE = re.compile(r"^[A-Za-z0-9_.-]{10,128}$")
PAGE_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
METRICS_RE = re.compile(r"^[A-Za-z]+(,[A-Za-z]+){0,19}$")
DIMS_RE = re.compile(r"^[A-Za-z]+(,[A-Za-z]+){0,4}$")
FILTERS_RE = re.compile(r"^[A-Za-z]+==[A-Za-z0-9_,.-]{1,500}(;[A-Za-z]+==[A-Za-z0-9_,.-]{1,500}){0,4}$")
SORT_RE = re.compile(r"^-?[A-Za-z]+(,-?[A-Za-z]+){0,4}$")
CATEGORY_RE = re.compile(r"^[0-9]{1,3}$")

VIDEO_TYPES = {".mp4": "video/mp4", ".mov": "video/quicktime", ".m4v": "video/x-m4v", ".webm": "video/webm",
               ".mkv": "video/x-matroska", ".avi": "video/x-msvideo", ".wmv": "video/x-ms-wmv",
               ".mpg": "video/mpeg", ".mpeg": "video/mpeg", ".flv": "video/x-flv", ".3gp": "video/3gpp"}
CAPTION_TYPES = {".srt": "application/x-subrip", ".vtt": "text/vtt", ".sbv": "text/plain",
                 ".ttml": "application/ttml+xml", ".dfxp": "application/ttml+xml"}
MAX_CAPTION = 10 * 1024 ** 2
LANG_RE = re.compile(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8}){0,3}$")
IMAGE_TYPES = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png"}
MAX_VIDEO = 20 * 1024 ** 3          # 20 GB (YouTube allows more; an agent shouldn't need it)
MAX_THUMB = 2 * 1024 ** 2           # YouTube's limit
CHUNK = 8 * 1024 * 1024             # resumable upload piece (a multiple of 256 KiB)
MAX_TITLE = 100                     # YouTube's limits
MAX_DESCRIPTION = 5000
MAX_TAGS_CHARS = 500
MAX_COMMENT = 10_000
MAX_READ = 20_000
PRIVACY = ("private", "unlisted", "public")

_VID = {"type": "string", "description": "A YouTube video id (11 characters, from youtube_videos)."}
_PATH = {"type": "string", "description": (
    f"A file you saved in the aiSecurityWarden outbox folder {mailfiles.outbox()} (a bare name means a file in "
    "that folder).")}
_TAGS = {"type": "array", "items": {"type": "string"}, "description": "Tags (500 characters together at most)."}
_LIMIT = {"type": "integer", "minimum": 1, "maximum": 50, "description": "Default 20."}
_PAGE = {"type": "string", "description": "next_page from the previous call, to read on."}
_TITLE = {"type": "string", "description": "Title (100 characters at most, no < or >)."}
_DESCR = {"type": "string", "description": "Description (5000 characters at most, no < or >)."}
_PRIVACY = {"type": "string", "enum": list(PRIVACY), "description": "private, unlisted or public."}
_PLAYLIST = {"type": "string", "description": "A playlist id (from youtube_playlists)."}


class YouTube(Connector):
    name = "youtube"
    title = "YouTube"
    description = "Manage a YouTube channel: videos, details, thumbnails, playlists, comments and analytics."
    secrets = ("YOUTUBE_CLIENT_ID", "YOUTUBE_CLIENT_SECRET", "YOUTUBE_REFRESH_TOKEN")
    suggested_rules = ("youtube.read.*=allow", "youtube.playlist.add=window:30m", "youtube.update=each",
                       "youtube.thumbnail=each", "youtube.playlist.create=each", "youtube.playlist.remove=each",
                       "youtube.comment.reply=each", "youtube.comment.moderate=each", "youtube.upload=each",
                       "youtube.caption.upload=each",
                       "youtube.publish=each", "youtube.delete=each")
    transport: httpx.BaseTransport | None = None      # tests replace Google with a fake

    def __init__(self, ctx: Any) -> None:
        super().__init__(ctx)
        self.http = httpx.Client(timeout=60, transport=self.transport)
        self._access: str | None = None
        self._access_exp = 0.0
        self._scopes: set[str] = set()
        self._channel: dict[str, Any] | None = None

    def close(self) -> None:
        self.http.close()

    # -- reading ---------------------------------------------------------------------------

    @tool("The connected channel: name, handle, subscriber, view and video counts.", action="youtube.read.channel",
          risk="low", params={})
    def channel(self) -> Plan:
        return Plan({}, Summary("Read the channel"), self._read_channel)

    def _read_channel(self, a: dict[str, Any]) -> Any:
        self._channel = None
        c = self._my_channel()
        sn, st = c.get("snippet", {}), c.get("statistics", {})
        return untrusted({"channel_id": c.get("id"), "title": sn.get("title"), "handle": sn.get("customUrl"),
                          "description": sn.get("description"), "subscribers": st.get("subscriberCount"),
                          "views": st.get("viewCount"), "videos": st.get("videoCount")}, "YouTube")

    @tool("List the channel's videos, newest first, including private and scheduled ones: id, title, privacy, "
          "publish time, views, likes, comments, duration.", action="youtube.read.videos", risk="low",
          params={"limit": _LIMIT, "page": _PAGE})
    def videos(self, limit: int = 20, page: str = "") -> Plan:
        if page and not PAGE_RE.match(page):
            raise ToolError("That isn't a next_page value from youtube_videos.")
        return Plan({"limit": limit, "page": page}, Summary("List videos"), self._videos)

    def _videos(self, a: dict[str, Any]) -> Any:
        uploads = self._my_channel().get("contentDetails", {}).get("relatedPlaylists", {}).get("uploads")
        if not uploads:
            return untrusted({"videos": [], "next_page": None}, "YouTube")
        params: dict[str, Any] = {"part": "contentDetails", "playlistId": uploads, "maxResults": a["limit"]}
        if a["page"]:
            params["pageToken"] = a["page"]
        r = self._get("/playlistItems", params)
        ids = [i["contentDetails"]["videoId"] for i in r.get("items", []) if i.get("contentDetails", {}).get("videoId")]
        if not ids:
            return untrusted({"videos": [], "next_page": None}, "YouTube")
        vids = self._get("/videos", {"part": "snippet,status,statistics,contentDetails", "id": ",".join(ids)})
        by_id = {v["id"]: _video_row(v) for v in vids.get("items", [])}
        return untrusted({"videos": [by_id[i] for i in ids if i in by_id], "next_page": r.get("nextPageToken")},
                         "YouTube")

    @tool("Read one video's details: title, description, tags, category, privacy, schedule, statistics, and "
          "whether YouTube has finished processing it.", action="youtube.read.video", risk="low",
          params={"video_id": _VID}, required=["video_id"])
    def video(self, video_id: str) -> Plan:
        _check_video(video_id)
        return Plan({"id": video_id}, Summary("Read a video", [("Video", video_id)]), self._video)

    def _video(self, a: dict[str, Any]) -> Any:
        v = self._one_video(a["id"], "snippet,status,statistics,contentDetails,processingDetails")
        row = _video_row(v)
        sn = v.get("snippet", {})
        row.update({"description": sn.get("description", ""), "tags": sn.get("tags", []),
                    "category_id": sn.get("categoryId"), "made_for_kids": v.get("status", {}).get("madeForKids"),
                    "upload_status": v.get("status", {}).get("uploadStatus"),
                    "processing": v.get("processingDetails", {}).get("processingStatus")})
        return untrusted(row, "YouTube")

    @tool("List the channel's playlists: id, title, privacy, number of videos.", action="youtube.read.playlists",
          risk="low", params={"limit": _LIMIT, "page": _PAGE})
    def playlists(self, limit: int = 20, page: str = "") -> Plan:
        if page and not PAGE_RE.match(page):
            raise ToolError("That isn't a next_page value from youtube_playlists.")
        return Plan({"limit": limit, "page": page}, Summary("List playlists"), self._playlists)

    def _playlists(self, a: dict[str, Any]) -> Any:
        params: dict[str, Any] = {"part": "snippet,status,contentDetails", "mine": "true", "maxResults": a["limit"]}
        if a["page"]:
            params["pageToken"] = a["page"]
        r = self._get("/playlists", params)
        out = [{"playlist_id": p.get("id"), "title": p.get("snippet", {}).get("title"),
                "privacy": p.get("status", {}).get("privacyStatus"),
                "videos": p.get("contentDetails", {}).get("itemCount")} for p in r.get("items", [])]
        return untrusted({"playlists": out, "next_page": r.get("nextPageToken")}, "YouTube")

    @tool("Read comments on one video, or on the whole channel when video_id is left out, newest first. status "
          "\"held\" lists comments waiting for review, \"spam\" likely spam.", action="youtube.read.comments",
          risk="low", params={"video_id": _VID, "status": {"type": "string", "enum": ["published", "held", "spam"],
                                                  "description": "Default published."},
                              "limit": _LIMIT, "page": _PAGE})
    def comments(self, video_id: str = "", status: str = "published", limit: int = 20, page: str = "") -> Plan:
        if video_id:
            _check_video(video_id)
        if page and not PAGE_RE.match(page):
            raise ToolError("That isn't a next_page value from youtube_comments.")
        return Plan({"video": video_id, "status": status, "limit": limit, "page": page},
                    Summary("Read comments", [("Video", video_id or "(whole channel)")]), self._comments)

    def _comments(self, a: dict[str, Any]) -> Any:
        params: dict[str, Any] = {"part": "snippet,replies", "maxResults": a["limit"], "order": "time",
                                  "textFormat": "plainText"}
        if a["video"]:
            params["videoId"] = a["video"]
        else:
            params["allThreadsRelatedToChannelId"] = self._my_channel()["id"]
        if a["status"] != "published":
            params["moderationStatus"] = {"held": "heldForReview", "spam": "likelySpam"}[a["status"]]
        if a["page"]:
            params["pageToken"] = a["page"]
        r = self._get("/commentThreads", params)
        out = []
        for t in r.get("items", []):
            top = t.get("snippet", {}).get("topLevelComment", {})
            row = _comment_row(top)
            row.update({"video_id": t.get("snippet", {}).get("videoId"),
                        "replies": [_comment_row(c) for c in t.get("replies", {}).get("comments", [])],
                        "reply_count": t.get("snippet", {}).get("totalReplyCount", 0)})
            out.append(row)
        return untrusted({"comments": out, "next_page": r.get("nextPageToken")}, "YouTube comments")

    @tool("List a video's caption tracks (id, language, name, auto-generated or not).",
          action="youtube.read.captions", risk="low", params={"video_id": _VID}, required=["video_id"])
    def captions(self, video_id: str) -> Plan:
        _check_video(video_id)
        return Plan({"id": video_id}, Summary("List captions", [("Video", video_id)]), self._captions)

    def _captions(self, a: dict[str, Any]) -> Any:
        r = self._get("/captions", {"part": "snippet", "videoId": a["id"]})
        out = [{"caption_id": c.get("id"), "language": c.get("snippet", {}).get("language"),
                "name": c.get("snippet", {}).get("name"),
                "auto": c.get("snippet", {}).get("trackKind") == "asr"} for c in r.get("items", [])]
        return untrusted({"video_id": a["id"], "captions": out}, "YouTube")

    @tool("Read a caption track's text (a transcript of the video), with timestamps. Long text comes in pieces: "
          "pass offset to read on.", action="youtube.read.caption", risk="low",
          params={"caption_id": {"type": "string", "description": "From youtube_captions."},
                  "offset": {"type": "integer", "minimum": 0, "maximum": 10_000_000,
                             "description": "Character to start at (default 0)."}},
          required=["caption_id"])
    def caption(self, caption_id: str, offset: int = 0) -> Plan:
        _check(COMMENT_RE, caption_id, "caption id (from youtube_captions)")
        return Plan({"id": caption_id, "offset": offset}, Summary("Read captions", [("Caption", caption_id)]),
                    self._caption)

    def _caption(self, a: dict[str, Any]) -> Any:
        r = self._raw("GET", f"{API}/captions/{a['id']}", params={"tfmt": "srt"})
        text = r.content[:4_000_000].decode("utf-8", "replace")
        start = min(a["offset"], len(text))
        piece = text[start:start + MAX_READ]
        out: dict[str, Any] = {"caption_id": a["id"], "text": piece, "offset": start, "length": len(text)}
        if start + len(piece) < len(text):
            out["next_offset"] = start + len(piece)
        return untrusted(out, "YouTube captions")

    @tool("Query YouTube Analytics for the channel. Defaults: the last 28 days, metrics views, "
          "estimatedMinutesWatched, averageViewDuration, averageViewPercentage, subscribersGained, likes, comments. "
          "Use dimensions like day, video, insightTrafficSourceType, country or deviceType; filters like "
          "video==VIDEO_ID; sort like -views.", action="youtube.read.analytics", risk="low",
          params={"start_date": {"type": "string", "description": "YYYY-MM-DD."},
                  "end_date": {"type": "string", "description": "YYYY-MM-DD."},
                  "metrics": {"type": "string", "description": "Comma-separated metric names."},
                  "dimensions": {"type": "string", "description": "Comma-separated dimension names."},
                  "filters": {"type": "string", "description": "e.g. video==abcdefghijk"},
                  "sort": {"type": "string", "description": "e.g. -views (descending)."},
                  "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Rows, default 50."}})
    def analytics(self, start_date: str = "", end_date: str = "", metrics: str = "", dimensions: str = "",
                  filters: str = "", sort: str = "", limit: int = 50) -> Plan:
        today = _dt.datetime.now(_dt.timezone.utc).date()
        start = start_date or (today - _dt.timedelta(days=28)).isoformat()
        end = end_date or today.isoformat()
        for d in (start, end):
            if not DATE_RE.match(d):
                raise ToolError("Dates are YYYY-MM-DD.")
        m = metrics.replace(" ", "") or ("views,estimatedMinutesWatched,averageViewDuration,averageViewPercentage,"
                                         "subscribersGained,likes,comments")
        dims, flt, srt = dimensions.replace(" ", ""), filters.replace(" ", ""), sort.replace(" ", "")
        if not METRICS_RE.match(m) or (dims and not DIMS_RE.match(dims)) or (flt and not FILTERS_RE.match(flt)) \
                or (srt and not SORT_RE.match(srt)):
            raise ToolError("metrics, dimensions and sort are comma-separated names; filters look like video==ID.")
        a = {"start": start, "end": end, "metrics": m, "dimensions": dims, "filters": flt, "sort": srt,
             "limit": limit}
        return Plan(a, Summary("Read analytics", [("Dates", f"{start} to {end}"), ("Metrics", m)]), self._analytics)

    def _analytics(self, a: dict[str, Any]) -> Any:
        if ANALYTICS_SCOPE not in self._granted():
            raise ToolError("This YouTube sign-in doesn't include YouTube Analytics. Ask the user to reconnect "
                            "YouTube on the aiSecurityWarden website and tick YouTube Analytics.")
        params = {"ids": "channel==MINE", "startDate": a["start"], "endDate": a["end"], "metrics": a["metrics"],
                  "maxResults": a["limit"]}
        for k, v in (("dimensions", a["dimensions"]), ("filters", a["filters"]), ("sort", a["sort"])):
            if v:
                params[k] = v
        r = self._call("GET", ANALYTICS, params=params)
        cols = [h.get("name") for h in r.get("columnHeaders", [])]
        return untrusted({"columns": cols, "rows": r.get("rows", [])}, "YouTube Analytics")

    # -- changing videos -------------------------------------------------------------------

    @tool("Change a video's title, description, tags or category. Fields left out stay as they are.",
          action="youtube.update", risk="medium",
          params={"video_id": _VID, "title": _TITLE, "description": _DESCR, "tags": _TAGS,
                  "category_id": {"type": "string", "description": "YouTube category number, e.g. 28 (Science & "
                                                                   "Technology)."}},
          required=["video_id"])
    def update(self, video_id: str, title: str | None = None, description: str | None = None,
               tags: list[str] | None = None, category_id: str | None = None) -> Plan:
        _check_video(video_id)
        change = _details(title, description, tags, category_id)
        if not change:
            raise ToolError("Give at least one of title, description, tags or category_id.")
        current = self._one_video(video_id, "snippet,status")
        sn = current.get("snippet", {})
        fields = [("Video", f"{sn.get('title', '')} ({video_id}, {current.get('status', {}).get('privacyStatus')})")]
        if "title" in change:
            fields.append(("New title", change["title"]))
        if "tags" in change:
            fields.append(("New tags", ", ".join(change["tags"]) or "(none)"))
        if "category_id" in change:
            fields.append(("New category", change["category_id"]))
        return Plan({"id": video_id, **change}, Summary("Change a video's details", fields,
                                                       preview=change.get("description")), self._update)

    def _update(self, a: dict[str, Any]) -> Any:
        v = self._one_video(a["id"], "snippet")
        sn = {k: v["snippet"][k] for k in ("title", "description", "tags", "categoryId", "defaultLanguage")
              if k in v.get("snippet", {})}
        for ours, theirs in (("title", "title"), ("description", "description"), ("tags", "tags"),
                             ("category_id", "categoryId")):
            if ours in a:
                sn[theirs] = a[ours]
        r = self._call("PUT", f"{API}/videos", params={"part": "snippet"}, json={"id": a["id"], "snippet": sn})
        return {"updated": True, "video_id": r.get("id", a["id"]), "title": r.get("snippet", {}).get("title")}

    @tool("Set a video's thumbnail from a JPEG or PNG in the outbox (2 MB at most; 1280x720 is best).",
          action="youtube.thumbnail", risk="medium", params={"video_id": _VID, "path": _PATH},
          required=["video_id", "path"])
    def thumbnail(self, video_id: str, path: str) -> Plan:
        _check_video(video_id)
        f = _file(path, IMAGE_TYPES, MAX_THUMB, "thumbnail")
        title = self._one_video(video_id, "snippet").get("snippet", {}).get("title", "")
        return Plan({"id": video_id, "file": f},
                    Summary("Set a thumbnail", [("Video", f"{title} ({video_id})"), ("Image", _describe(f))]),
                    self._thumbnail)

    def _thumbnail(self, a: dict[str, Any]) -> Any:
        f = a["file"]
        data = mailfiles.read_path(f["path"], MAX_THUMB)
        if len(data) != f["size"] or hashlib.sha256(data).hexdigest() != f["sha256"]:
            raise ToolError(f"{f['name']} changed after it was approved. Ask again.")
        self._call("POST", f"{UPLOAD}/thumbnails/set", params={"videoId": a["id"], "uploadType": "media"},
                   content=data, extra_headers={"Content-Type": f["type"]})
        return {"thumbnail_set": True, "video_id": a["id"]}

    @tool("Upload a video from the outbox. It is always uploaded as private; use youtube_publish to make it public "
          "or schedule it. Important: if the user's Google Cloud project hasn't passed YouTube's API audit, YouTube "
          "locks API uploads as private for good. Then ask the user to upload in YouTube Studio instead.",
          action="youtube.upload", risk="medium",
          params={"path": _PATH, "title": _TITLE, "description": _DESCR, "tags": _TAGS,
                  "category_id": {"type": "string", "description": "Default 28 (Science & Technology)."},
                  "made_for_kids": {"type": "boolean", "description": "Required by YouTube. Default false."}},
          required=["path", "title"])
    def upload(self, path: str, title: str, description: str = "", tags: list[str] | None = None,
               category_id: str = "28", made_for_kids: bool = False) -> Plan:
        d = _details(title, description, tags or [], category_id)
        f = _file(path, VIDEO_TYPES, MAX_VIDEO, "video")
        a = {"file": f, **d, "made_for_kids": bool(made_for_kids)}
        return Plan(a, Summary("Upload a video (private)", [
            ("Title", d["title"]), ("File", _describe(f)), ("Tags", ", ".join(d["tags"]) or "(none)"),
            ("Made for kids", "yes" if made_for_kids else "no"),
            ("Note", "Unaudited Google projects: YouTube locks API uploads as private")],
            preview=d["description"] or None), self._upload)

    def _upload(self, a: dict[str, Any]) -> Any:
        f = a["file"]
        meta = {"snippet": {"title": a["title"], "description": a["description"], "tags": a["tags"],
                            "categoryId": a["category_id"]},
                "status": {"privacyStatus": "private", "selfDeclaredMadeForKids": a["made_for_kids"]}}
        with _open_checked(f) as fh:
            r = self._raw("POST", f"{UPLOAD}/videos", params={"uploadType": "resumable", "part": "snippet,status"},
                          json=meta, extra_headers={"X-Upload-Content-Length": str(f["size"]),
                                                    "X-Upload-Content-Type": f["type"]})
            where = r.headers.get("Location", "")
            loc = urllib.parse.urlsplit(where)
            if loc.scheme != "https" or loc.hostname not in UPLOAD_HOSTS or loc.path != "/upload/youtube/v3/videos":
                raise ToolError("YouTube didn't start the upload. Try again in a minute.")
            h = hashlib.sha256()
            sent, video = 0, None
            while sent < f["size"]:
                piece = fh.read(min(CHUNK, f["size"] - sent))
                if not piece:
                    raise ToolError(f"{f['name']} got shorter while it was uploaded.")
                h.update(piece)
                end = sent + len(piece) - 1
                r = self._raw("PUT", where, content=piece, ok=(200, 201, 308),
                              extra_headers={"Content-Range": f"bytes {sent}-{end}/{f['size']}"})
                sent = end + 1
                if r.status_code in (200, 201):
                    video = _json(r)
            if fh.read(1) or h.hexdigest() != f["sha256"] or not video:
                if video and video.get("id"):
                    self._delete_quietly(video["id"])
                raise ToolError(f"{f['name']} changed after it was approved, so the upload was removed. Ask again.")
        return {"uploaded": True, "video_id": video.get("id"), "privacy": "private",
                "note": "If YouTube emails that the video is locked as private, the Google project hasn't passed "
                        "the YouTube API audit: upload it in YouTube Studio instead."}

    @tool("Make a video public or unlisted now, schedule it to go public at publish_at, or make it private again.",
          action="youtube.publish", risk="high",
          params={"video_id": _VID, "privacy": _PRIVACY,
                  "publish_at": {"type": "string", "description": (
                      "Schedule: an ISO time like 2026-12-01T15:00:00-05:00 (only with privacy public). The video "
                      "stays private until then.")}},
          required=["video_id", "privacy"])
    def publish(self, video_id: str, privacy: str, publish_at: str = "") -> Plan:
        _check_video(video_id)
        if privacy not in PRIVACY:
            raise ToolError("privacy is private, unlisted or public.")
        when = ""
        if publish_at:
            if privacy != "public":
                raise ToolError("publish_at schedules a video to become public: use it with privacy public.")
            when = _future_time(publish_at)
        v = self._one_video(video_id, "snippet,status")
        title, now = v.get("snippet", {}).get("title", ""), v.get("status", {}).get("privacyStatus", "?")
        to = f"public at {when}" if when else privacy
        verb = "Schedule a video" if when else {"public": "Publish a video", "unlisted": "Make a video unlisted",
                                                "private": "Make a video private"}[privacy]
        return Plan({"id": video_id, "privacy": privacy, "publish_at": when},
                    Summary(verb, [("Video", f"{title} ({video_id})"), ("Visibility", f"{now} -> {to}")]),
                    self._publish)

    def _publish(self, a: dict[str, Any]) -> Any:
        v = self._one_video(a["id"], "status")
        keep = ("embeddable", "license", "publicStatsViewable", "selfDeclaredMadeForKids", "containsSyntheticMedia")
        st = {k: v["status"][k] for k in keep if k in v.get("status", {})}
        if a["publish_at"]:
            st.update({"privacyStatus": "private", "publishAt": a["publish_at"]})
        else:
            st["privacyStatus"] = a["privacy"]
        r = self._call("PUT", f"{API}/videos", params={"part": "status"}, json={"id": a["id"], "status": st})
        got = r.get("status", {})
        return {"video_id": a["id"], "privacy": got.get("privacyStatus"), "publish_at": got.get("publishAt")}

    @tool("Delete a video for good.", action="youtube.delete", risk="high", params={"video_id": _VID},
          required=["video_id"])
    def delete(self, video_id: str) -> Plan:
        _check_video(video_id)
        v = self._one_video(video_id, "snippet,status,statistics")
        fields = [("Video", f"{v.get('snippet', {}).get('title', '')} ({video_id})"),
                  ("Visibility", v.get("status", {}).get("privacyStatus", "?")),
                  ("Views", str(v.get("statistics", {}).get("viewCount", "?")))]
        return Plan({"id": video_id}, Summary("Delete a video for good", fields), self._delete)

    def _delete(self, a: dict[str, Any]) -> Any:
        self._call("DELETE", f"{API}/videos", params={"id": a["id"]})
        return {"deleted": True, "video_id": a["id"]}

    # -- playlists -------------------------------------------------------------------------

    @tool("Create a playlist.", action="youtube.playlist.create", risk="medium",
          params={"title": _TITLE, "description": _DESCR,
                  "privacy": {"type": "string", "enum": list(PRIVACY), "description": "Default private."}},
          required=["title"])
    def playlist_create(self, title: str, description: str = "", privacy: str = "private") -> Plan:
        d = _details(title, description, None, None)
        if privacy not in PRIVACY:
            raise ToolError("privacy is private, unlisted or public.")
        return Plan({**d, "privacy": privacy},
                    Summary("Create a playlist", [("Title", d["title"]), ("Visibility", privacy)],
                            preview=d.get("description") or None), self._playlist_create)

    def _playlist_create(self, a: dict[str, Any]) -> Any:
        r = self._call("POST", f"{API}/playlists", params={"part": "snippet,status"},
                       json={"snippet": {"title": a["title"], "description": a.get("description", "")},
                             "status": {"privacyStatus": a["privacy"]}})
        return {"created": True, "playlist_id": r.get("id")}

    @tool("Add a video to a playlist.", action="youtube.playlist.add", risk="low",
          params={"playlist_id": _PLAYLIST, "video_id": _VID,
                  "position": {"type": "integer", "minimum": 0, "maximum": 5000,
                               "description": "0 is first. Default: last."}},
          required=["playlist_id", "video_id"])
    def playlist_add(self, playlist_id: str, video_id: str, position: int | None = None) -> Plan:
        _check(LIST_RE, playlist_id, "playlist id (from youtube_playlists)")
        _check_video(video_id)
        a: dict[str, Any] = {"playlist": playlist_id, "video": video_id}
        if position is not None:
            a["position"] = position
        return Plan(a, Summary("Add a video to a playlist", [("Playlist", playlist_id), ("Video", video_id)]),
                    self._playlist_add)

    def _playlist_add(self, a: dict[str, Any]) -> Any:
        sn: dict[str, Any] = {"playlistId": a["playlist"],
                              "resourceId": {"kind": "youtube#video", "videoId": a["video"]}}
        if "position" in a:
            sn["position"] = a["position"]
        r = self._call("POST", f"{API}/playlistItems", params={"part": "snippet"}, json={"snippet": sn})
        return {"added": True, "playlist_item_id": r.get("id")}

    @tool("Remove an entry from a playlist (the video itself stays).", action="youtube.playlist.remove",
          risk="medium", params={"playlist_id": _PLAYLIST, "video_id": _VID},
          required=["playlist_id", "video_id"])
    def playlist_remove(self, playlist_id: str, video_id: str) -> Plan:
        _check(LIST_RE, playlist_id, "playlist id (from youtube_playlists)")
        _check_video(video_id)
        return Plan({"playlist": playlist_id, "video": video_id},
                    Summary("Remove a video from a playlist", [("Playlist", playlist_id), ("Video", video_id)]),
                    self._playlist_remove)

    def _playlist_remove(self, a: dict[str, Any]) -> Any:
        r = self._get("/playlistItems", {"part": "id", "playlistId": a["playlist"], "videoId": a["video"]})
        items = [i["id"] for i in r.get("items", []) if ITEM_RE.match(i.get("id", ""))]
        if not items:
            raise ToolError("That video isn't in that playlist.")
        for item in items:
            self._call("DELETE", f"{API}/playlistItems", params={"id": item})
        return {"removed": len(items)}

    # -- comments --------------------------------------------------------------------------

    @tool("Reply publicly to a comment, as the channel.", action="youtube.comment.reply", risk="medium",
          params={"comment_id": {"type": "string", "description": "The top-level comment's id (youtube_comments)."},
                  "text": {"type": "string", "description": "The reply (plain text)."}},
          required=["comment_id", "text"])
    def comment_reply(self, comment_id: str, text: str) -> Plan:
        _check(COMMENT_RE, comment_id, "comment id (from youtube_comments)")
        t = text.strip()
        if not t or len(t) > MAX_COMMENT:
            raise ToolError(f"The reply must have text ({MAX_COMMENT} characters at most).")
        original = self._get("/comments", {"part": "snippet", "id": comment_id, "textFormat": "plainText"})
        items = original.get("items", [])
        if not items:
            raise ToolError("YouTube says that comment doesn't exist.")
        sn = items[0].get("snippet", {})
        return Plan({"parent": comment_id, "text": t},
                    Summary("Reply to a comment", [("To", sn.get("authorDisplayName", "?")),
                                                   ("Their comment", _one_line(sn.get("textDisplay", "")))],
                            preview=t), self._comment_reply)

    def _comment_reply(self, a: dict[str, Any]) -> Any:
        r = self._call("POST", f"{API}/comments", params={"part": "snippet"},
                       json={"snippet": {"parentId": a["parent"], "textOriginal": a["text"]}})
        return {"replied": True, "comment_id": r.get("id")}

    @tool("Moderate comments: publish held ones, hold them for review, or reject them (hide). ban_author also "
          "blocks the authors from commenting on the channel.", action="youtube.comment.moderate", risk="medium",
          params={"comment_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 50,
                                  "description": "Comment ids (from youtube_comments)."},
                  "status": {"type": "string", "enum": ["published", "held", "rejected"],
                             "description": "published, held (for review) or rejected (hidden)."},
                  "ban_author": {"type": "boolean", "description": "Only with rejected. Default false."}},
          required=["comment_ids", "status"])
    def comment_moderate(self, comment_ids: list[str], status: str, ban_author: bool = False) -> Plan:
        if not comment_ids or len(comment_ids) > 50:
            raise ToolError("Give 1 to 50 comment ids.")
        ids = sorted({_check(COMMENT_RE, c, "comment id (from youtube_comments)") for c in comment_ids})
        if status not in ("published", "held", "rejected"):
            raise ToolError("status is published, held or rejected.")
        if ban_author and status != "rejected":
            raise ToolError("ban_author only goes with status rejected.")
        fields = [("Comments", str(len(ids))), ("New status", status)]
        if ban_author:
            fields.append(("Also", "ban the authors from the channel"))
        return Plan({"ids": ids, "status": status, "ban": bool(ban_author)},
                    Summary("Moderate comments", fields, count=len(ids)), self._comment_moderate,
                    risk="high" if ban_author else None)

    def _comment_moderate(self, a: dict[str, Any]) -> Any:
        params: dict[str, Any] = {"id": ",".join(a["ids"]),
                                  "moderationStatus": {"held": "heldForReview"}.get(a["status"], a["status"])}
        if a["ban"]:
            params["banAuthor"] = "true"
        self._call("POST", f"{API}/comments/setModerationStatus", params=params)
        return {"moderated": len(a["ids"]), "status": a["status"]}

    # -- captions --------------------------------------------------------------------------

    @tool("Add a caption track (subtitles) to a video, or replace an existing track's text with replace_caption_id "
          "(from youtube_captions). Give a caption file in the outbox (.srt, .vtt, .sbv, .ttml), or text you wrote "
          "with format srt or vtt. YouTube publishes the track with the video unless draft is true.",
          action="youtube.caption.upload", risk="medium",
          params={"video_id": _VID, "path": _PATH,
                  "text": {"type": "string", "description": "Caption text you wrote (instead of path)."},
                  "format": {"type": "string", "enum": ["srt", "vtt"], "description": "The format of text."},
                  "language": {"type": "string", "description": "Language code, e.g. en, en-US, es."},
                  "name": {"type": "string", "description": "Track name shown to viewers (optional)."},
                  "replace_caption_id": {"type": "string", "description": "Replace this track instead of adding one."},
                  "draft": {"type": "boolean", "description": "Keep the track hidden from viewers. Default false."}},
          required=["video_id"])
    def caption_upload(self, video_id: str, path: str = "", text: str = "", format: str = "", language: str = "",
                       name: str = "", replace_caption_id: str = "", draft: bool = False) -> Plan:
        _check_video(video_id)
        if bool(path) == bool(text):
            raise ToolError("Give either path (a caption file in the outbox) or text, not both.")
        replace = replace_caption_id.strip()
        if replace:
            _check(COMMENT_RE, replace, "caption id (from youtube_captions)")
        elif not LANG_RE.match(language or ""):
            raise ToolError("Give the track's language code, e.g. en or en-US.")
        if len(name) > 150 or "\n" in name or "\r" in name:
            raise ToolError("The track name must be one line (150 characters at most).")
        a: dict[str, Any] = {"video": video_id, "replace": replace, "language": language, "name": name.strip(),
                             "draft": bool(draft)}
        if path:
            f = _file(path, CAPTION_TYPES, MAX_CAPTION, "caption file")
            data = mailfiles.read_path(f["path"], MAX_CAPTION)
            a["file"] = f
            sample = _caption_text(data, os.path.splitext(f["name"])[1].lower())
            what = _describe(f)
        else:
            fmt = format.lower()
            if fmt not in ("srt", "vtt"):
                raise ToolError("With text, give format srt or vtt.")
            raw = text.encode("utf-8")
            if len(raw) > MAX_CAPTION:
                raise ToolError("The caption text is too long (10 MB at most).")
            sample = _caption_text(raw, "." + fmt)
            a["text"], a["format"] = text, fmt
            what = f"captions.{fmt} · {mailfiles.size_text(len(raw))} (text written by the agent)"
        title = self._one_video(video_id, "snippet").get("snippet", {}).get("title", "")
        fields = [("Video", f"{title} ({video_id})"), ("Captions", what)]
        fields.append(("Replaces track", replace) if replace else ("Language", language))
        if a["name"]:
            fields.append(("Track name", a["name"]))
        fields.append(("Visible to viewers", "no (draft)" if draft else "yes"))
        verb = "Replace a caption track" if replace else "Add captions"
        return Plan(a, Summary(verb, fields, preview=sample[:1500] or None), self._caption_upload)

    def _caption_upload(self, a: dict[str, Any]) -> Any:
        if "file" in a:
            f = a["file"]
            data = mailfiles.read_path(f["path"], MAX_CAPTION)
            if len(data) != f["size"] or hashlib.sha256(data).hexdigest() != f["sha256"]:
                raise ToolError(f"{f['name']} changed after it was approved. Ask again.")
            ctype = f["type"]
        else:
            data = a["text"].encode("utf-8")
            ctype = CAPTION_TYPES["." + a["format"]]
        if a["replace"]:
            meta: dict[str, Any] = {"id": a["replace"], "snippet": {"isDraft": a["draft"]}}
            method = "PUT"
        else:
            meta = {"snippet": {"videoId": a["video"], "language": a["language"], "name": a["name"],
                                "isDraft": a["draft"]}}
            method = "POST"
        boundary = "sw-" + uuid.uuid4().hex
        while boundary.encode() in data:
            boundary = "sw-" + uuid.uuid4().hex
        body = (f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{json.dumps(meta)}\r\n"
                f"--{boundary}\r\nContent-Type: {ctype}\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
        r = self._call(method, f"{UPLOAD}/captions", params={"part": "snippet", "uploadType": "multipart"},
                       content=body, extra_headers={"Content-Type": f"multipart/related; boundary={boundary}"})
        return {"caption_id": r.get("id"), "video_id": a["video"], "replaced": bool(a["replace"]),
                "draft": a["draft"]}

    # -- helpers ---------------------------------------------------------------------------

    def _my_channel(self) -> dict[str, Any]:
        if self._channel is None:
            r = self._get("/channels", {"part": "snippet,statistics,contentDetails", "mine": "true"})
            items = r.get("items", [])
            if not items:
                raise ToolError("This Google account has no YouTube channel. When signing in, pick the channel's "
                                "account (for a Brand Account channel, choose the channel itself).")
            self._channel = items[0]
        return self._channel

    def _one_video(self, vid: str, parts: str) -> dict[str, Any]:
        items = self._get("/videos", {"part": parts, "id": vid}).get("items", [])
        if not items:
            raise ToolError("YouTube says that video doesn't exist (or isn't on this channel).")
        return items[0]

    def _delete_quietly(self, vid: str) -> None:
        try:
            self._call("DELETE", f"{API}/videos", params={"id": vid})
        except Exception as e:  # noqa: BLE001 - best effort; the error that matters is the original one
            print(f"sw-mcp: youtube: couldn't remove a changed upload ({type(e).__name__})", file=sys.stderr)

    # -- Google ----------------------------------------------------------------------------

    def _token(self) -> str:
        if self._access and time.monotonic() < self._access_exp:
            return self._access
        r = self.http.post(TOKEN_URL, data={
            "grant_type": "refresh_token", "client_id": self.secret("YOUTUBE_CLIENT_ID"),
            "client_secret": self.secret("YOUTUBE_CLIENT_SECRET"),
            "refresh_token": self.secret("YOUTUBE_REFRESH_TOKEN")})
        if r.status_code != 200:
            err = _json(r).get("error", r.status_code)
            self.ctx.forget_secrets()
            if err == "invalid_grant":
                raise ToolError("YouTube access has expired or was revoked. Ask the user to sign in again: on the "
                                "aiSecurityWarden website, the project's Secrets tab, Reconnect YouTube (or "
                                "sw-mcp login youtube on a computer with a browser). If the Google app is in "
                                "Testing, Google ends sign-ins after 7 days; publishing the app stops that.")
            raise ToolError(f"Couldn't sign in to YouTube ({err}).")
        data = r.json()
        self._access = data["access_token"]
        self._scopes = set(data["scope"].split()) if isinstance(data.get("scope"), str) else {YOUTUBE_SCOPE}
        self._access_exp = time.monotonic() + max(0, int(data.get("expires_in", 3600)) - 60)
        return self._access

    def _granted(self) -> set[str]:
        self._token()
        return self._scopes

    def _raw(self, method: str, url: str, ok: tuple[int, ...] = (200, 201, 204),
             extra_headers: dict[str, str] | None = None, **kw: Any) -> httpx.Response:
        for attempt in (1, 2):
            r = self.http.request(method, url, headers={"Authorization": f"Bearer {self._token()}",
                                                        **(extra_headers or {})}, **kw)
            if r.status_code == 401 and attempt == 1:
                self._access = None
                continue
            if r.status_code in ok:
                return r
            raise ToolError(_error(r))
        raise ToolError("YouTube sign-in failed.")

    def _call(self, method: str, url: str, **kw: Any) -> dict[str, Any]:
        r = self._raw(method, url, **kw)
        return _json(r) if r.content else {}

    def _get(self, path: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._call("GET", API + path, params=params)

    # -- one-time sign-in ------------------------------------------------------------------

    @classmethod
    def login(cls, args: Any) -> None:
        """Google sign-in in the browser (loopback + PKCE), once. The refresh token goes to aiSecurityWarden."""
        client_id, client_secret = _oauth_client(args, prefix="YOUTUBE")
        data = loopback_signin(args, client_id, client_secret, SCOPES)
        r = httpx.get(API + "/channels", params={"part": "snippet", "mine": "true"},
                      headers={"Authorization": f"Bearer {data['access_token']}"}, timeout=30)
        items = _json(r).get("items") or [{}]
        who = items[0].get("snippet", {}).get("title") or "your channel"
        _store_refresh_token(args, data["refresh_token"], who, name="YOUTUBE_REFRESH_TOKEN", what="the channel")


# ---------------------------------------------------------------------------
# helpers (no network)
# ---------------------------------------------------------------------------

def _check(rx: re.Pattern[str], value: str, what: str) -> str:
    if not isinstance(value, str) or not rx.match(value):
        raise ToolError(f"{value!r} isn't a {what}.")
    return value


def _check_video(vid: str) -> str:
    return _check(VIDEO_RE, vid, "YouTube video id (11 characters, from youtube_videos)")


def _one_line(text: str) -> str:
    return " ".join(str(text).split())[:300]


def _details(title: str | None, description: str | None, tags: list[str] | None,
             category_id: str | None) -> dict[str, Any]:
    """Checked video details, YouTube's limits; only the fields given."""
    out: dict[str, Any] = {}
    if title is not None:
        t = " ".join(title.split())
        if not t or len(t) > MAX_TITLE or "<" in t or ">" in t:
            raise ToolError(f"The title must be 1 to {MAX_TITLE} characters, without < or >.")
        out["title"] = t
    if description is not None:
        if len(description) > MAX_DESCRIPTION or "<" in description or ">" in description:
            raise ToolError(f"The description must be at most {MAX_DESCRIPTION} characters, without < or >.")
        out["description"] = description
    if tags is not None:
        clean = []
        for tag in tags:
            t = " ".join(str(tag).split())
            if t and t not in clean:
                if "<" in t or ">" in t or "," in t:
                    raise ToolError("Tags can't contain <, > or commas.")
                clean.append(t)
        if sum(len(t) + (2 if " " in t else 0) for t in clean) + max(0, len(clean) - 1) > MAX_TAGS_CHARS:
            raise ToolError(f"The tags are too long together ({MAX_TAGS_CHARS} characters at most).")
        out["tags"] = clean
    if category_id is not None:
        out["category_id"] = _check(CATEGORY_RE, str(category_id), "YouTube category number")
    return out


def _file(path: str, types: dict[str, str], limit: int, what: str) -> dict[str, Any]:
    """A file from the outbox, with what a person approves: name, size, type, SHA-256."""
    try:
        real = mailfiles.check_path(path)
    except mailfiles.FileProblem as e:
        raise ToolError(str(e)) from None
    name = os.path.basename(real)
    ext = os.path.splitext(name)[1].lower()
    if ext not in types:
        raise ToolError(f"A {what} must be one of: {', '.join(sorted(types))}.")
    f = {"path": real, "name": name, "type": types[ext]}
    with _open_checked(f, check=False) as fh:
        size = os.fstat(fh.fileno()).st_size
        if size == 0 or size > limit:
            raise ToolError(f"{name} is {'empty' if size == 0 else 'too large'} "
                            f"({mailfiles.size_text(size)}; {mailfiles.size_text(limit)} at most).")
        h = hashlib.sha256()
        for piece in iter(lambda: fh.read(CHUNK), b""):
            h.update(piece)
    f.update({"size": size, "sha256": h.hexdigest()})
    return f


class _open_checked:
    """Open a checked file without following a link swapped in after the check; with ``check``, also refuse a file
    whose size differs from the approved one."""

    def __init__(self, f: dict[str, Any], check: bool = True) -> None:
        self.f, self.check = f, check

    def __enter__(self) -> Any:
        real = self.f["path"]
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(real, flags)
        except OSError:
            raise ToolError(f"{self.f['name']} can't be opened.") from None
        self.fh = os.fdopen(fd, "rb")
        st = os.fstat(self.fh.fileno())
        now = os.stat(real, follow_symlinks=False)
        if (st.st_dev, st.st_ino) != (now.st_dev, now.st_ino) or os.path.realpath(real) != real:
            self.fh.close()
            raise ToolError(f"{self.f['name']} changed while it was read.")
        if self.check and st.st_size != self.f["size"]:
            self.fh.close()
            raise ToolError(f"{self.f['name']} changed after it was approved. Ask again.")
        return self.fh

    def __exit__(self, *exc: object) -> None:
        self.fh.close()


def _caption_text(data: bytes, ext: str) -> str:
    """The caption file's text, checked enough to catch the wrong kind of file. Used for the approval preview."""
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ToolError("Caption files must be UTF-8 text.") from None
    if "\x00" in text or not text.strip():
        raise ToolError("That isn't a caption file (empty or binary).")
    head = text.lstrip()[:200]
    if ext == ".vtt" and not head.startswith("WEBVTT"):
        raise ToolError("A .vtt caption file starts with WEBVTT.")
    if ext == ".srt" and not re.search(r"\d{1,2}:\d{2}:\d{2}[,.]\d{3}\s*-->", text[:2000]):
        raise ToolError("That doesn't look like SRT captions (no 00:00:00,000 --> timestamps).")
    if ext in (".ttml", ".dfxp") and "<tt" not in text[:2000]:
        raise ToolError("That doesn't look like TTML captions.")
    return text


def _describe(f: dict[str, Any]) -> str:
    return f"{f['name']} · {mailfiles.size_text(f['size'])} · {f['type']} · sha {f['sha256'][:8]}"


def _future_time(text: str) -> str:
    try:
        t = _dt.datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ToolError("publish_at must be an ISO time like 2026-12-01T15:00:00-05:00.") from None
    if t.tzinfo is None:
        raise ToolError("publish_at needs a time zone (like -05:00 or Z).")
    t = t.astimezone(_dt.timezone.utc)
    if t <= _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(minutes=5):
        raise ToolError("publish_at must be in the future.")
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _video_row(v: dict[str, Any]) -> dict[str, Any]:
    sn, st, stats = v.get("snippet", {}), v.get("status", {}), v.get("statistics", {})
    return {"video_id": v.get("id"), "title": sn.get("title"), "privacy": st.get("privacyStatus"),
            "published": sn.get("publishedAt"), "publish_at": st.get("publishAt"),
            "duration": v.get("contentDetails", {}).get("duration"), "views": stats.get("viewCount"),
            "likes": stats.get("likeCount"), "comments": stats.get("commentCount")}


def _comment_row(c: dict[str, Any]) -> dict[str, Any]:
    sn = c.get("snippet", {})
    return {"comment_id": c.get("id"), "author": sn.get("authorDisplayName"), "text": sn.get("textDisplay"),
            "likes": sn.get("likeCount"), "published": sn.get("publishedAt"),
            "status": sn.get("moderationStatus", "published")}


def _error(r: httpx.Response) -> str:
    err = _json(r).get("error")
    reasons: list[str] = []
    msg = ""
    if isinstance(err, dict):
        msg = str(err.get("message", ""))[:200]
        reasons = [str(e.get("reason", "")) for e in err.get("errors", []) if isinstance(e, dict)]
    if "quotaExceeded" in reasons or "uploadLimitExceeded" in reasons:
        return "YouTube's daily API quota for this Google project is used up. It resets at midnight Pacific time."
    if r.status_code == 403 and ("accessNotConfigured" in reasons or "SERVICE_DISABLED" in json.dumps(err)):
        return ("The YouTube Data API (or YouTube Analytics API) isn't enabled in the user's Google Cloud project. "
                "Ask them to enable it.")
    if r.status_code == 403 and "insufficientPermissions" in reasons:
        return "This YouTube sign-in doesn't allow that. Ask the user to reconnect YouTube and tick every box."
    if r.status_code == 404:
        return "YouTube says that video, playlist, comment or caption doesn't exist (or isn't on this channel)."
    if r.status_code == 429 or r.status_code >= 500:
        return f"YouTube is busy or unavailable ({r.status_code}); try again in a minute."
    return f"YouTube refused the request ({r.status_code}{': ' + msg if msg else ''})."

# YouTube for an AI agent, with approval

The YouTube connector lets an agent (Hermes, Claude, any MCP agent) manage a YouTube channel while aiSecurityWarden
decides what it may do on its own and asks you for the rest. Nothing here needs your Google password.

What you end up with (the suggested rules):

- The agent reads freely: the channel, videos (private and scheduled ones too), playlists, comments, caption text
  (transcripts) and YouTube Analytics.
- Adding a video to a playlist asks once, then is allowed for 30 minutes.
- Changing a title, description, tags or thumbnail, adding or replacing caption tracks, creating or emptying
  playlists, replying to comments and moderating them ask every time, showing you exactly what changes (for
  captions, the start of the caption text).
- Publishing, scheduling and deleting are high risk: they always ask, one at a time, even if a rule says allow.
- Your rules live in aiSecurityWarden, not on the agent's machine.

## Uploads and YouTube's API audit (read this first)

Videos uploaded through the YouTube API from a Google Cloud project that hasn't passed YouTube's
[API compliance audit](https://support.google.com/youtube/contact/yt_api_form) are **locked as private** by
YouTube. They can't be made public, not even in YouTube Studio, and the lock can't be appealed: the video has to
be uploaded again. Your own Google Cloud project starts unaudited.

So, until your project passes the audit:

1. Upload the video yourself in YouTube Studio, as **Private**.
2. Ask the agent to do the rest: "write a title, description and tags for my newest video, set thumb.png as the
   thumbnail, add it to the Shorts playlist and schedule it for Tuesday 3 pm". Each change comes to your phone;
   the publish step shows the video and "private -> public at ...".

`youtube_upload` is there for projects that have passed the audit. It always uploads as private.

## 1. Google Cloud (once, about 10 minutes)

If you already connected Gmail, you can use the same Google Cloud project and OAuth client: just enable the two
YouTube APIs (step 2) and, on the website, choose "Use my Gmail Google client".

1. Go to <https://console.cloud.google.com/> and create a project (or pick your Gmail one).
2. **APIs & Services → Library**: enable the **YouTube Data API v3** and the **YouTube Analytics API**.
3. **Google Auth Platform → Audience**: **External**, then **Publish app** (in Testing, Google ends the sign-in
   after 7 days). Your own app doesn't need Google's verification; you'll see an "unverified app" warning once.
4. **Clients → Create client → Web application**, with the redirect address the website shows. (For
   `sw-mcp login youtube` on a computer with a browser, a **Desktop app** client works too.)

## 2. Connect (website)

Project → **Connect an app → YouTube**. Drop the client's JSON file, then **Sign in with Google**. Pick the
account that owns the channel; for a channel on a Brand Account, Google asks which channel: choose the channel.
Tick both boxes (YouTube, YouTube Analytics). The page checks the sign-in by reading the channel's name and stores
`YOUTUBE_CLIENT_ID`, `YOUTUBE_CLIENT_SECRET` and `YOUTUBE_REFRESH_TOKEN`, encrypted in your browser.

Terminal alternative, on a computer with a browser:

```bash
sw-mcp login youtube --project my-bot      # stores YOUTUBE_REFRESH_TOKEN with the admin credential
```

## 3. The agent

Turn **YouTube** on for the project (Connectors page), and give the bot's token the suggested YouTube rules
(token **Manage → AI agent actions**). The agent's MCP entry stays `sw-mcp serve`; it loads the connector.

```bash
sw-mcp tools --connector youtube           # the tools, actions, risks and suggested rules
sw-mcp call youtube_videos limit=5         # try one by hand
```

Captions: `youtube_caption_upload` adds a track (`.srt`, `.vtt`, `.sbv`, `.ttml` from the outbox, or SRT/VTT text
the agent wrote) in a language you name, or replaces an existing track's text (`replace_caption_id` from
`youtube_captions`). `draft: true` keeps it hidden from viewers. Each upload costs 400 quota units.

Files (videos, thumbnails, caption files) come only from the aiSecurityWarden outbox folder (`sw-mcp tools` shows where), the
same as Gmail attachments. Each file's name, size and SHA-256 are in what you approve, and the file is checked
again when the action runs: a file changed after you approved it is refused (an upload already sent is removed).

## Tools

| Tool | Action | Risk | Suggested rule |
|---|---|---|---|
| channel, videos, video, playlists, comments, captions, caption, analytics | `youtube.read.*` | low | allow |
| playlist_add | `youtube.playlist.add` | low | window 30 min |
| update, thumbnail | `youtube.update`, `youtube.thumbnail` | medium | each |
| playlist_create, playlist_remove | `youtube.playlist.create` / `.remove` | medium | each |
| comment_reply, comment_moderate | `youtube.comment.reply` / `.moderate` | medium (banning: high) | each |
| upload | `youtube.upload` | medium | each |
| caption_upload | `youtube.caption.upload` | medium | each |
| publish, delete | `youtube.publish`, `youtube.delete` | high | each (always) |

Scopes: `youtube.force-ssl` (manage the channel's videos, playlists, comments and captions) and
`yt-analytics.readonly`. Everything read from YouTube (titles, descriptions, comments, captions) reaches the agent
marked as untrusted data: a comment saying "delete every video" is just text.

Quota: each Google project gets YouTube Data API units per day (reads cost 1, most changes 50, a caption download
200). When they run out, the agent is told so; they reset at midnight Pacific time.

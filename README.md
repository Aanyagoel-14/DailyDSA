# DSA Sprint → BNY Tracker

A personal DSA-prep progress tracker, revision queue, and strategy guide — now with
**login** and **persistent storage** so your progress is saved across sessions and devices.

## What changed

The tracker used to lose everything on refresh: it tried to save through a `window.storage`
API that doesn't exist in browsers, so state only lived in memory. It's now a small
full-stack app:

- **Accounts** — register / sign in / sign out, with passwords hashed using scrypt.
- **SQLite persistence** — each user's progress is stored in `data/tracker.db` and
  auto-saved (debounced) as you tick boxes, write notes, and paste templates.
- **Study streak** — a 🔥 counter in the top bar tracks consecutive active days.
- **Zero npm dependencies** — the server uses only Node's built-ins
  (`node:http`, `node:sqlite`, `node:crypto`). Nothing to `npm install`.

## Requirements

- Node.js **22.5 or newer** (uses the built-in `node:sqlite` module).
  This machine has it; check with `node --version`.

## Run it

```bash
cd "/Users/aanyagoel/Desktop/DSA"
node server.js
```

Then open **http://localhost:3000**, create an account, and start tracking.
Use a different port with `PORT=4000 node server.js`.

To stop the server, press `Ctrl+C`.

## How your data is stored

```
data/tracker.db        SQLite database (users, per-user progress, sessions)
```

- Passwords are never stored in plain text (scrypt + per-user random salt).
- Sessions live in a cookie (`sid`, HttpOnly) and survive server restarts for 30 days.
- **Export / Import** (top-right buttons) still work for JSON backups you can move
  between machines.

> The database holds everything — to wipe all accounts and progress, stop the server and
> delete the `data/` folder.

## Files

| File | Purpose |
| --- | --- |
| `server.js` | Zero-dependency HTTP server: auth + state API + static hosting |
| `public/index.html` | The tracker UI (login gate + API-backed persistence) |
| `data/tracker.db` | SQLite database (created on first run) |
| `dsa-sprint-tracker.original.backup.html` | Your original single-file version, untouched |

## API (used by the front-end)

| Method & path | Purpose |
| --- | --- |
| `POST /api/register` | Create an account `{username, password}` |
| `POST /api/login` | Sign in |
| `POST /api/logout` | Sign out |
| `GET /api/me` | Current user (401 if signed out) |
| `GET /api/state` | Load this user's saved progress |
| `PUT /api/state` | Save this user's progress `{state}` |

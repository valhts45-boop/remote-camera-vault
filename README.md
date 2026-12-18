# Remote Camera Vault

Umbrel-ready Go application that copies completed video recordings from Xiaomi cameras over SMB to local SSD storage. It includes a web interface, multiple camera profiles, scheduled scans, manual sync, and an activity log.

## First run

Set a strong application password and start the container:

```sh
APP_PASSWORD='choose-a-long-password' docker compose up -d --build
```

Open `http://<mini-pc-address>:8090` and sign in as `admin` (or the value of `APP_USER`). Add a camera with its SMB server address, share, optional folder, SMB account, and a destination below `/recordings`. Set an interval of at least 30 seconds. The container needs network access to the camera's SMB server on TCP port 445.

The example Compose file persists settings under `./data` and recordings under `./recordings`. For a normal Docker deployment, set `RECORDINGS_DIR` to the host folder on the SSD.

On umbrelOS, once installed as an Umbrel app, grant the app write access to the chosen SSD folder under **App settings в†’ Storage в†’ Access to your folders**. Mount it into the `app` service at `/recordings`, then set camera destinations to `/recordings/<camera-name>`. Output uses Umbrel's local folder mount; Windows network credentials are not needed.

The web interface and settings API use HTTP Basic authentication. Keep the interface on a trusted LAN. The camera SMB password is stored in `/data/settings.json` with owner-only file permissions; use a dedicated read-only account on the camera share.

## Behavior

- Supports up to 20 SMB camera shares.
- Copies `.mp4`, `.m4v`, `.mov`, `.avi`, `.mkv`, `.ts`, `.dav`, and `.h264` video files while preserving subfolders.
- Ignores files modified in the last two minutes to avoid copying recordings that are still being written.
- Writes to a `.partial` file first, then renames it after a successful copy. Files with the same destination size are skipped on later scans.
- Configurable retention removes old video files from the local SSD and SMB source. SMB files are removed only after a complete scan and only when a same-sized local copy exists. The requested defaults are 7 days on SMB and 20 days on the SSD; setting a retention value to `0` disables cleanup for that location.
- Copy operations preserve the source modification time so SSD retention is based on the recording file's age rather than the time it was copied.
- The status API reports the live copied-file count and byte progress for the active camera profile; the web interface displays both as a progress bar.
- Stores app settings in `/data/settings.json`; recordings are written to the configured destination path.
- `GET /health` returns HTTP 204 when the server is available.

## Notes

The first release handles SMB2/3 using NTLM credentials. If the camera is on another network, routing and firewall rules must permit the mini-PC to reach TCP 445. Do not expose SMB directly to the public internet.


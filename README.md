# Remote Camera Vault

Umbrel-ready Go application that copies completed video recordings from Xiaomi cameras over SMB to local SSD storage. It includes a small web interface, multiple camera profiles, scheduled scans, a manual **Sync now** action, and a recent activity log.

## First run

Build and start the container with Docker Compose:

```sh
docker compose up -d --build
```

Open `http://<mini-pc-address>:8090`. Add a camera and enter its SMB server address, share name, optional folder, read-only SMB account, and a destination below `/recordings`. Set an interval of at least 30 seconds. The container needs network access to the camera's SMB server on TCP port 445.

The example Compose file persists settings under `./data` and recordings under `./recordings`. For an Umbrel deployment, map those volumes to persistent app-data and SSD directories. Keep the web interface on a trusted LAN; it has no user login. The SMB password is stored in `/data/settings.json` with owner-only file permissions. Use a dedicated read-only account on the camera share.

## Behavior

- Supports up to 20 SMB camera shares.
- Copies `.mp4`, `.m4v`, `.mov`, `.avi`, `.mkv`, `.ts`, `.dav`, and `.h264` video files while preserving subfolders.
- Ignores files modified in the last two minutes to avoid copying recordings that are still being written.
- Writes to a `.partial` file first, then renames it after a successful copy. Files with the same destination size are skipped on later scans.
- Stores app settings in `/data/settings.json`; recordings are written to the configured destination path.
- `GET /health` returns HTTP 204 when the server is available.

## Notes

This is the initial working version. The first release handles SMB2/3 using NTLM credentials. Confirm that each camera exposes its recordings as a Windows/SMB share and that the mini-PC can reach it. If the camera is on a different network, routing and firewall rules must permit the mini-PC to reach TCP 445; do not expose SMB directly to the public internet.


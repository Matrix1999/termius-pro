# MATRIX SSH

A real browser-based SSH/SFTP workspace for your own authorized servers, hosted by Homedroid. React, TypeScript, Tailwind, Vite, Node.js, Express, ssh2 and xterm.js. No Termius, Tailscale, fixed VPS address or built-in account credentials.

## Homedroid deployment

Create a Git deployment from https://github.com/Matrix1999/termius-pro.git, branch main.

- Runtime: Node.js (20 or newer)
- Port: 3001 (or set PORT to the chosen port)
- Build: npm install --include=dev && npm run build
- Start: npm start
- Environment: MATRIX_PASSWORD = a unique long password, optional; if absent, a persistent random password is printed in deployment logs.
- HOST defaults to 127.0.0.1. Use 0.0.0.0 only if Homedroid requires it and the network is trusted or access is protected.

Open http://127.0.0.1:3001 on the device. Unlock, choose Servers > Add, enter the VPS host/IP, username and password or private key. Verify the SHA256 host key against the actual VPS console before connecting. For example, the VPS administrator can run ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub and compare the fingerprint for the negotiated key algorithm.

## Features

- Live SSH shell, PTY, resize, ANSI output and mobile Ctrl/Tab/arrow shortcuts.
- SFTP graphical listing, navigation, search, browser downloads, multi-file uploads with progress/cancel, rename, mkdir and delete (empty directories only).
- Text editor for UTF-8 files up to 1 MiB; overwrites use OpenSSH atomic rename support.
- Folder download as ZIP, streamed from SFTP through the local Node.js ZIP engine; no remote archive command required. Symbolic links are preserved as links, including dangling links. Hidden files and empty directories are included. Unsupported special files, incompatible filenames or inaccessible entries abort the archive rather than silently omitting anything. ZIP does not guarantee restoration of device nodes, sockets, FIFO contents, hard-link identity or Unix ownership. Individual downloads need only SFTP.
- Local saved server profiles and verified host fingerprints; Active VPS credentials are encrypted in the local server vault for automatic reconnection.
- Pure black, red and white UI with green animated online status and real connection state polling.
- One active remote connection per authenticated workspace session. Switching servers closes the previous connection. Terminal stays mounted when switching tabs.

## Security and limitations

Run only on loopback by default. Do not publish this administration interface directly to the public internet. If using a private HTTPS reverse proxy, set MATRIX_ORIGIN to the exact browser origin and MATRIX_SECURE_COOKIE=1; configure the proxy to forward WebSockets and enforce its own access controls. Workspace auth uses a random session cookie, same-origin mutation checks, login rate limiting and a persistent browser cookie (up to 400 days). SSH host keys must be explicitly verified. Never commit passwords or private keys. Use a non-root remote account where possible. Server credentials are held in process memory as needed for the active connection. Browser profile metadata is not encrypted and contains no SSH secrets.

Initial implementation: test on your actual Homedroid runtime and SSH server before relying on it. No split terminals or persistent background transfers. Folder archives are ZIP. Browser download progress is managed by the browser; upload progress is displayed in the app. Downloaded files go to your browser's configured download location.

## Version 1.1

Remote OS detection uses uname and /etc/os-release with an unknown fallback. Terminal full-screen mode, font size, output search, copy/paste, clear view, extra keys, file sorting, hidden-file toggle and permission editing.

## Version 1.2

OS-specific locally bundled logos on active and saved hosts and the terminal dock. Terminal opens in full-screen mode by default. ZIP preflight checks every entry before download; symlinks retain their targets and are not traversed.

## Local development

npm install --include=dev
npm run build
npm start

For development run npm start in one terminal and npm run dev in another, then use Vite's local URL. The Vite proxy is for development only; use the production origin for actual authentication testing.

## Bulk operations
Select via check button or context menu. Select all includes hidden and filtered entries. ZIP selected items, copy/move to another directory using Paste here, or permanently delete selected trees after confirmation. Existing destinations are rejected. Copy preserves ordinary files, directories, symlinks, basic permissions and timestamps; ownership and hard-link identity are not preserved. Move uses remote rename and may fail across filesystems. Operations report individual failures; recursive deletion is not atomic.

Bulk selection downloads use short-lived, session-bound tickets; Select All includes hidden entries even when hidden by the current filter. Recursive delete requires explicit confirmation. Copy and move reject existing destination names, with per-item success/failure reporting. Moves require the remote SFTP server to support the requested rename (cross-filesystem moves may fail). Bulk operations are not transactional across selected items.

## Persistent workspace 1.4

The AES-256-GCM encrypted workspace vault and separate key are stored in `$HOME/.matrix-ssh` (or `MATRIX_DATA_DIR`), outside the repository. Preserve that directory across redeploys; both files are readable by the runtime OS user, who can decrypt the vault. The app is single-user and a new login revokes the previous browser token. Closing or locking the browser does not unlink the VPS. The power icon unlinks and removes stored credentials. A linked VPS is restored on startup and transport failure; changed host keys or failed authentication require manual action. A one-time relink after this upgrade is needed. The terminal survives browser detaches and if tmux is already installed remotely, SSH transport/backend restarts as well. Without tmux a new shell is necessary after SSH loss. Unlink attempts to end the named tmux session if the VPS is reachable. Browser tab and file path are remembered locally. Do not expose this admin workspace without independent access controls.

CI includes a restart test covering encrypted vault persistence, browser token restoration, lock without unlink, and explicit unlink. Homedroid uses `/root` as HOME, so the default vault is `/root/.matrix-ssh`, outside `/srv/<deployment>`.

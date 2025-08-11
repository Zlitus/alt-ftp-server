# ALT FTP/FTPS Server

A modern, lightweight, and secure FTP/FTPS server built entirely with Deno—no external dependencies required.
Perfect for personal use or projects that need a simple, reliable, and easy-to-deploy FTP solution.

## ✨ Features

- **FTP + FTPS**: Plain FTP / Implicit FTPS (TLS from the start) / Explicit FTPS (AUTH TLS upgrade).
- **Modern FTP Commands**: Includes `MLSD`, `MLST`, `SIZE`, `MDTM`, and more.
- **Zero External Dependencies**: Powered entirely by Deno’s built-in APIs.
- **Active & Passive Modes**: Full `PASV`/`EPSV` (passive) and `PORT`/`EPRT` (active) support
	- **Active mode**: IPv4 only is supported for now. You can block suspicious ports and enforce client IP match.
- **User Management**: Simple user configuration via `config.json` with support for read-only and read-write permissions, and jailed home directories.
- **Brute-Force Protection**: Tracks failed logins and persists bans.
- **Logging**: All activity logged to server.log and the console.

## ⚙️ How It Works

- **`config.json`**: The main configuration file, server port, IP, users, TLS, and security settings.
- **`ftp.js`**: Core server code that handles connections and transfers.
- **`server.log`**: Plain-text activity log.
- **`login_attempts.json`**: Tracks failed logins to block brute-force attempts.

## ▶️ How to Run

You must have [Deno](https://deno.land/manual/getting_started/installation) installed on your system.
Configure your server by editing the `config.json` file:

### TLS Configuration (`tls`)

- **`active`**: `true` for **Implicit FTPS**. The server starts directly in TLS mode on the specified port.
- **`explicit`**: `true` for **Explicit FTPS**. The server starts in plain text and waits for the client to send the `AUTH TLS` command to upgrade the connection.
- `cert` & `key`: Paths to your TLS certificate and key files.
- **`minVersion`** (Optional): A string specifying the minimum TLS version to support (e.g., `"TLSv1.2"`, `"TLSv1.3"`).
- **`cipherSuites`** (Optional): An array of strings specifying the allowed cipher suites. If omitted, a default set will be used by Deno.

*Note: You can enable both `active` and `explicit` modes, although a typical setup uses one or the other.*

### Active Mode Security (`activeMode`)

- **`forceClientIp`**: If `true`, the server will reject `PORT`/`EPRT` commands where the IP address does not match the connecting client's IP. This is a security measure to prevent FTP bounce attacks.
- **`blockedPorts`**: An array of ports that the server is forbidden to connect to in active mode. This prevents the server from being used to scan other services on the network.

If you're using FTPS (`active` or `explicit`), generate a self-signed certificate:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365
```

### Run the Server

```bash
deno run --allow-net --allow-read --allow-write ftp.js
```

You can now connect using any FTP client supporting your chosen mode.

## 📦 Build as a Standalone Binary

You can compile the server into a single executable using [deno compile](https://deno.land/manual/tools/compiler).
This lets you deploy it without requiring Deno to be installed on the target machine.

```bash
deno compile \
	--allow-net \
	--allow-read \
	--allow-write \
	--output ftp-server \
	ftp.js
```

The resulting binary (ftp-server) can be copied to any compatible system and run directly:

```bash
./ftp-server
```

Make sure to also include your config.json, certificates (if using FTPS), and any files in the served directory.

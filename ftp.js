import config from './config.json' with {type: 'json'};

const log = async(level, message) => {
	const formattedMessage = `[${new Date().toISOString()}] [${level.toUpperCase()}] ${message}`;
	console.log(formattedMessage);

	try {
		await Deno.writeTextFile('./server.log', formattedMessage + '\n', {append: true});
	} catch (e) {
		console.error(`[CRITICAL] Failed to write to log file: ${e.message}`);
	}
};

const pathResolve = (base, path) => {
	if (path.startsWith('/')) {
		base = '/';
		path = path.substring(1);
	}

	const segments = base === '/' ? [] : base.split('/').filter(p => p.length > 0);
	for (const segment of path.split('/').filter(p => p.length > 0)) {
		if (segment === '..') {
			segments.pop();
		} else if (segment !== '.') {
			segments.push(segment);
		}
	}

	const resolved = '/' + segments.join('/');
	return resolved === '' ? '/' : resolved;
};

try {
	await Deno.mkdir(`${config.serveDir}/public`, {recursive: true});
	await Deno.writeTextFile(
		`${config.serveDir}/README.txt`,
		'Welcome to the ALT FTP(S) Server!'
	);
} catch (e) {
	await log('critical', `Error during base directory setup: ${e.message}`);
	Deno.exit(1);
}

const serverTlsOptions = {};
const clientTlsOptions = {};

if (config.tls.active || config.tls.explicit) {
	try {
		await Deno.stat(config.tls.cert);
		await Deno.stat(config.tls.key);

		serverTlsOptions.certFile = config.tls.cert;
		serverTlsOptions.keyFile = config.tls.key;
		serverTlsOptions.alpnProtocols = ['ftp'];
		clientTlsOptions.alpnProtocols = ['ftp'];

		if (config.tls.minVersion) {
			serverTlsOptions.minVersion = config.tls.minVersion;
			clientTlsOptions.minVersion = config.tls.minVersion;
		}
		if (config.tls.cipherSuites) {
			serverTlsOptions.cipherSuites = config.tls.cipherSuites;
			clientTlsOptions.cipherSuites = config.tls.cipherSuites;
		}

	} catch (e) {
		await log('critical', `TLS Error: Certificate or key file missing. ${e.message}`);
		await log('critical', `\tPlease create them with: openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365`);
		await log('critical', `\tOr disable TLS by setting 'active: false' and 'explicit: false' in the configuration.`);
		Deno.exit(1);
	}
}

const globalBaseRealPath = await Deno.realPath(config.serveDir);
await log('info', `Root directory served is: ${globalBaseRealPath}`);
await log('info', `Server started on ${config.serverIp}:${config.port}. Implicit TLS: ${config.tls.active}. Explicit TLS: ${config.tls.explicit}.`);

const LOGIN_ATTEMPTS_FILE = './login_attempts.json';
const MAX_ATTEMPTS = 5;
const BAN_DURATION_MS = 5 * 60 * 1000;

const loadLoginAttempts = async () => {
	try {
		const data = await Deno.readTextFile(LOGIN_ATTEMPTS_FILE);
		await log('info', 'Login attempts file loaded.');
		return new Map(JSON.parse(data));
	} catch (e) {
		if (e instanceof Deno.errors.NotFound) {
			await log('info', 'No login attempts file found, creating a new one.');
			return new Map();
		}
		await log('warning', `Error loading login attempts file: ${e.message}`);
		return new Map();
	}
}

let loginAttempts = await loadLoginAttempts();

const saveLoginAttempts = async () => {
	try {
		await Deno.writeTextFile(LOGIN_ATTEMPTS_FILE, JSON.stringify(Array.from(loginAttempts.entries())));
	} catch (e) {
		await log('error', `Error saving login attempts: ${e.message}`);
	}
}

setInterval(async () => {
	const now = Date.now();
	let updated = false;
	for (const [ip, data] of loginAttempts.entries()) {
		if (now > data.bannedUntil + BAN_DURATION_MS || (data.count === 0 && now > data.lastAttempt + BAN_DURATION_MS)) {
			loginAttempts.delete(ip);
			updated = true;
		}
	}
	if (updated) {
		await log('info', 'Cleaning up old login attempts.');
		await saveLoginAttempts();
	}
}, 60 * 1000);

const listener = config.tls.active
	? Deno.listenTls({port: config.port, hostname: config.serverIp, ...serverTlsOptions})
	: Deno.listen({port: config.port, hostname: config.serverIp})
;

const getMdtmString = (date) => {
	const pad = (n) => n.toString().padStart(2, '0');
	const d = date ? new Date(date) : new Date();
	return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
};

const modeToString = (mode) => {
	if (mode === null || mode === undefined) return 'rwxr-xr-x'; // Fallback for systems without Unix modes (like Windows)
	const r = 4, w = 2, x = 1;
	const u = (mode >> 6) & 7;
	const g = (mode >> 3) & 7;
	const o = mode & 7;
	return [u, g, o].map(p => ((p & r) ? 'r' : '-') + ((p & w) ? 'w' : '-') + ((p & x) ? 'x' : '-')).join('');
};

const formatListEntry = (name, info) => {
	const perms = (info.isDirectory ? 'd' : '-') + modeToString(info.mode);
	const date = info.mtime ? new Date(info.mtime) : new Date();
	const dateStr = date.toLocaleDateString('en-US', {month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'}).replace(',', '');
	return `${perms} 1 user group ${info.size.toString().padStart(12)} ${dateStr} ${name}`;
};

class DataConnectionError extends Error {}
class TlsUpgradeSignal extends Error {}

async function handleConnection(conn) {
	const remoteAddr = conn.remoteAddr;
	await log('info', `[${remoteAddr.hostname}] Client connected.`);

	let currentConn = conn;
	let writer = currentConn.writable.getWriter();
	let reader = currentConn.readable.getReader();

	let dataListener = null;
	let dataConnPromise = null;
	let activeDataParams = null;
	let transferAbortController = null;

	let user = null;
	let isAuthenticated = false;
	let userBasePath = null;
	let cwd = null;

	let type = 'I';
	let isSecure = config.tls.active;
	let protectionLevel = isSecure ? 'P' : 'C';
	let renameFrom = null;
	let restOffset = 0;
	let buffer = '';
	let idleTimeoutId = null;

	const send = (message) => writer.write(new TextEncoder().encode(message + '\r\n'));

	const resolvePath = async (pathStr, forCreation = false) => {
		if (!isAuthenticated || !userBasePath) throw new Error('Not authenticated.');

		const intendedPath = pathResolve(cwd, pathStr);
		const realUserBasePath = await Deno.realPath(userBasePath);

		if (!intendedPath.startsWith(realUserBasePath)) {
			throw new Deno.errors.PermissionDenied('Access denied: path is outside the user root.');
		}

		if (forCreation) {
			const parentDir = pathResolve(intendedPath, '..');
			try {
				const realParentDir = await Deno.realPath(parentDir);
				if (!realParentDir.startsWith(realUserBasePath)) {
					throw new Deno.errors.PermissionDenied('Parent path resolves outside the user root via symlink.');
				}
				const parentStat = await Deno.stat(realParentDir);
				if (!parentStat.isDirectory) {
					throw new Deno.errors.PermissionDenied('Parent path is not a directory.');
				}
			} catch (e) {
				if (e instanceof Deno.errors.NotFound) {
					throw new Deno.errors.PermissionDenied('Parent directory does not exist.');
				}
				throw e;
			}
			return intendedPath;
		} else {
			try {
				const realPath = await Deno.realPath(intendedPath);
				if (!realPath.startsWith(realUserBasePath)) {
					throw new Deno.errors.PermissionDenied('Access denied: path resolves outside the user root.');
				}
				return realPath;
			} catch (e) {
				if (e instanceof Deno.errors.NotFound) {
					throw new Deno.errors.NotFound(`Path not found: ${pathStr}`);
				}
				throw e;
			}
		}
	};

	const canWrite = () => isAuthenticated && user.perms === 'readwrite';

	const closeConnection = async (message) => {
		if (message) await send(message).catch(() => {});
		clearTimeout(idleTimeoutId);
		await closeDataConnection();
		try {
			writer.releaseLock();
			reader.releaseLock();
			currentConn.close();
		} catch(e) {}
	};

	const suspendIdleTimeout = () => clearTimeout(idleTimeoutId);
	const resetIdleTimeout = () => {
		suspendIdleTimeout();
		idleTimeoutId = setTimeout(() => {
			log('info', `[${remoteAddr.hostname}] Disconnecting for inactivity.`);
			closeConnection('421 Idle timeout, closing connection.');
		}, config.idleTimeout);
	};

	const closeDataConnection = async () => {
		if (dataListener) {
			try {
				const dataConn = await dataConnPromise;
				if (dataConn) dataConn.close();
			} catch(e) {}
			try { dataListener.close(); } catch (e) {}
		}
		dataListener = null;
		dataConnPromise = null;
		activeDataParams = null;
		transferAbortController = null;
	};

	const getDataConnection = async () => {
		const timeoutPromise = new Promise((_, reject) => setTimeout(() => reject(new DataConnectionError('Data connection timeout.')), config.dataConnectionTimeout));

		let connectionPromise;
		if (activeDataParams) {
			const {hostname, port} = activeDataParams;
			connectionPromise = (protectionLevel === 'P' && isSecure)
				? Deno.connectTls({hostname, port, ...clientTlsOptions})
				: Deno.connect({hostname, port})
			;
		} else if (dataConnPromise) {
			connectionPromise = dataConnPromise;
		} else {
			throw new Error('Data connection not initiated.');
		}

		return Promise.race([connectionPromise, timeoutPromise]);
	};

	const commands = {
		'AUTH': async (arg) => {
			const method = arg.toUpperCase();
			if (method !== 'TLS') {
				await send('504 Command not implemented for that parameter.');
				return;
			}
			if (!config.tls.explicit) {
				await send('502 AUTH TLS not configured.');
				return;
			}
			if (isSecure) {
				await send('503 Bad sequence of commands; connection is already secure.');
				return;
			}

			await send('234 Proceed with negotiation.');

			try {
				const tlsConn = await Deno.startTls(currentConn, serverTlsOptions);

				currentConn = tlsConn;
				isSecure = true;
				protectionLevel = 'P';

				await log('info', `[${remoteAddr.hostname}] Connection upgraded to TLS.`);
				throw new TlsUpgradeSignal();

			} catch (e) {
				await log('error', `[${remoteAddr.hostname}] TLS upgrade failed: ${e.message}`);
				await closeConnection('421 Service not available, closing control connection.');
			}
		},
		'USER': async (arg) => {
			if (config.users[arg]) {
				user = {username: arg, ...config.users[arg]};
				await send(`331 User ${arg} OK. Password required.`);
			} else {
				user = null;
				await send('530 Invalid user.');
			}
		},
		'PASS': async (arg) => {
			const ip = remoteAddr.hostname;
			const attemptInfo = loginAttempts.get(ip) || {count: 0, lastAttempt: 0, bannedUntil: 0};

			if (attemptInfo.bannedUntil > Date.now()) {
				await log('warning', `[${ip}] Connection refused, IP is banned.`);
				await closeConnection('421 Too many login attempts, please try again later.');
				return;
			}

			if (user && user.pass === arg) {
				await log('info', `[${ip}] User '${user.username}' authenticated successfully.`);
				loginAttempts.delete(ip);
				await saveLoginAttempts();
				isAuthenticated = true;
				const homePath = `${globalBaseRealPath}/${user.homeDir}`.replace(/\/+/g, '/');
				userBasePath = await Deno.realPath(homePath);
				cwd = userBasePath;
				await Deno.mkdir(cwd, {recursive: true}).catch(() => {});
				await send(`230 OK. Logged in. Current directory is ${user.homeDir}`);
			} else {
				attemptInfo.count++;
				attemptInfo.lastAttempt = Date.now();

				if (attemptInfo.count >= MAX_ATTEMPTS) {
					attemptInfo.bannedUntil = Date.now() + BAN_DURATION_MS;
					await log('critical', `[${ip}] IP banned for ${BAN_DURATION_MS / 1000}s after ${attemptInfo.count} attempts.`);
					await send('421 Too many login attempts. This IP is temporarily blocked.');
				} else {
					const delay = Math.pow(2, attemptInfo.count) * 100;
					await log('warning', `[${ip}] Failed login attempt #${attemptInfo.count} for user '${user?.username || '(unknown)'}'. Delay: ${delay}ms.`);
					await new Promise(resolve => setTimeout(resolve, delay));
					await send('530 Login incorrect.');
				}

				loginAttempts.set(ip, attemptInfo);
				await saveLoginAttempts();
				isAuthenticated = false;
				user = null;
				if (attemptInfo.bannedUntil > 0) await closeConnection();
			}
		},
		'FEAT': async () => {
			let features = '211-Features:\r\n' + ' SIZE\r\n' + ' MDTM\r\n' + ' REST STREAM\r\n' + ' MLST Type*;Size*;Modify*;\r\n' + ' MLSD\r\n' + ' EPSV\r\n' + ' EPRT\r\n' + ' PORT\r\n' + ' SITE CHMOD\r\n';
			if (config.tls.explicit || config.tls.active) {
				features += ' AUTH TLS\r\n' + ' PBSZ\r\n' + ' PROT\r\n';
			}
			features += ' OPTS UTF8\r\n' + '211 End\r\n';
			await writer.write(new TextEncoder().encode(features));
		},
		'PBSZ': async (arg) => {
			if (!isSecure) {
				await send('503 Bad sequence of commands. Use AUTH first.');
				return;
			}
			if (arg === '0') {
				await send('200 PBSZ set to 0.');
			} else {
				await send('501 Argument not supported.');
			}
		},
		'SYST': async () => await send('215 UNIX Type: L8'),
		'TYPE': async (arg) => {
			const requestedType = arg.toUpperCase();
			if (requestedType === 'I') {
				type = 'I';
				await send('200 Type set to I.');
			} else if (requestedType === 'A') {
				await send('200 Type set to A (handled as binary).');
			} else {
				await send('501 Unrecognized type.');
			}
		},
		'PROT': async (arg) => {
			if (!isSecure) {
				await send('503 Bad sequence of commands. Use AUTH first.');
				return;
			}
			const level = arg.toUpperCase();
			if (level === 'P' || level === 'C') {
				protectionLevel = level;
				await send(`200 Protection level set to ${level}.`);
			} else {
				await send('504 Command not implemented for that parameter.');
			}
		},
		'PWD': async () => await send(`257 "${cwd.replace(userBasePath, '') || '/'}" is the current directory.`),
		'CDUP': async () => await commands.CWD('..'),
		'CWD': async (arg) => {
			const newPath = await resolvePath(arg, false);
			const stat = await Deno.stat(newPath);
			if (!stat.isDirectory) {
				await send('550 Not a directory.');
				return;
			}
			cwd = newPath;
			await send(`250 Directory successfully changed.`);
		},
		'PASV': async () => {
			await closeDataConnection();
			for (let i = 0; i < 3; i++) {
				const pasvPort = Math.floor(Math.random() * (config.pasv.port_max - config.pasv.port_min + 1)) + config.pasv.port_min;
				try {
					const listenOptions = {port: pasvPort, hostname: config.serverIp};
					dataListener = (protectionLevel === 'P' && isSecure)
						? Deno.listenTls({...listenOptions, ...serverTlsOptions})
						: Deno.listen(listenOptions)
					;

					dataConnPromise = dataListener.accept();

					const p1 = Math.floor(pasvPort / 256);
					const p2 = pasvPort % 256;
					const ipParts = (config.pasv.address || config.serverIp).split('.');
					await send(`227 Entering Passive Mode (${ipParts.join(',')},${p1},${p2}).`);
					return;
				} catch (e) {
					if (e instanceof Deno.errors.AddrInUse) continue;
					throw e;
				}
			}
			throw new Error('Could not find an available port for PASV.');
		},
		'EPSV': async () => {
			await closeDataConnection();
			for (let i = 0; i < 3; i++) {
				const pasvPort = Math.floor(Math.random() * (config.pasv.port_max - config.pasv.port_min + 1)) + config.pasv.port_min;
				try {
					const listenOptions = {port: pasvPort, hostname: config.serverIp};
					dataListener = (protectionLevel === 'P' && isSecure)
						? Deno.listenTls({...listenOptions, ...serverTlsOptions})
						: Deno.listen(listenOptions)
					;

					dataConnPromise = dataListener.accept();
					await send(`229 Entering Extended Passive Mode (|||${pasvPort}|).`);
					return;
				} catch (e) {
					if (e instanceof Deno.errors.AddrInUse) continue;
					throw e;
				}
			}
			throw new Error('Could not find an available port for EPSV.');
		},
		'PORT': async (arg) => {
			const parts = arg.split(',');
			if (parts.length !== 6) {
				await send('501 Syntax error in parameters or arguments.');
				return;
			}
			const [h1, h2, h3, h4, p1, p2] = parts.map(Number);
			if (parts.some(isNaN)) {
				await send('501 Syntax error in parameters or arguments.');
				return;
			}
			const hostname = `${h1}.${h2}.${h3}.${h4}`;
			const port = (p1 << 8) + p2;

			if (config.activeMode) {
				if (config.activeMode.forceClientIp && hostname !== remoteAddr.hostname) {
					await log('warning', `[${remoteAddr.hostname}] PORT command rejected: IP mismatch. Client sent ${hostname}.`);
					await send('550 PORT command failed. IP address must match client IP.');
					return;
				}
				if (config.activeMode.blockedPorts?.includes(port)) {
					await log('warning', `[${remoteAddr.hostname}] PORT command rejected: Blocked port ${port}.`);
					await send(`550 PORT command failed. Port ${port} is blocked.`);
					return;
				}
			}

			activeDataParams = {hostname, port};
			await send('200 PORT command successful.');
		},
		'EPRT': async (arg) => {
			const parts = arg.split(arg[0]);
			if (parts.length !== 5 || parts[1] !== '1') {
				await send('522 Network protocol not supported, use (1).');
				return;
			}
			const hostname = parts[2];
			const port = parseInt(parts[3], 10);
			if (isNaN(port)) {
				await send('501 Syntax error in parameters or arguments.');
				return;
			}

			if (config.activeMode) {
				if (config.activeMode.forceClientIp && hostname !== remoteAddr.hostname) {
					await log('warning', `[${remoteAddr.hostname}] EPRT command rejected: IP mismatch. Client sent ${hostname}.`);
					await send('550 EPRT command failed. IP address must match client IP.');
					return;
				}
				if (config.activeMode.blockedPorts?.includes(port)) {
					await log('warning', `[${remoteAddr.hostname}] EPRT command rejected: Blocked port ${port}.`);
					await send(`550 EPRT command failed. Port ${port} is blocked.`);
					return;
				}
			}

			activeDataParams = {hostname, port};
			await send('200 EPRT command successful.');
		},
		'LIST': async (arg) => {
			const listPath = arg ? await resolvePath(arg, false) : cwd;
			await send('150 Here comes the directory listing.');
			suspendIdleTimeout();
			const listDataConn = await getDataConnection();
			const dataWriter = listDataConn.writable.getWriter();
			for await (const dirEntry of Deno.readDir(listPath)) {
				try {
					const info = await Deno.stat(pathResolve(listPath, dirEntry.name));
					const line = formatListEntry(dirEntry.name, info);
					await dataWriter.write(new TextEncoder().encode(`${line}\r\n`));
				} catch (e) {
					log('warning', `Could not stat file ${dirEntry.name}: ${e.message}`);
				}
			}
			await dataWriter.close();
			await send('226 Directory send OK.');
			await closeDataConnection();
			resetIdleTimeout();
		},
		'NLST': async (arg) => {
			const listPath = arg ? await resolvePath(arg, false) : cwd;
			await send('150 Here comes the directory listing.');
			suspendIdleTimeout();
			const listDataConn = await getDataConnection();
			const dataWriter = listDataConn.writable.getWriter();
			for await (const dirEntry of Deno.readDir(listPath)) {
				await dataWriter.write(new TextEncoder().encode(`${dirEntry.name}\r\n`));
			}
			await dataWriter.close();
			await send('226 Directory send OK.');
			await closeDataConnection();
			resetIdleTimeout();
		},
		'MLSD': async (arg) => {
			const listPath = arg ? await resolvePath(arg, false) : cwd;
			await send('150 Here comes the directory listing.');
			suspendIdleTimeout();
			const listDataConn = await getDataConnection();
			const dataWriter = listDataConn.writable.getWriter();
			for await (const dirEntry of Deno.readDir(listPath)) {
				try {
					const info = await Deno.stat(pathResolve(listPath, dirEntry.name));
					const mdtmString = getMdtmString(info.mtime);
					const facts = `Type=${info.isDirectory ? 'dir' : 'file'};Size=${info.size};Modify=${mdtmString};`;
					await dataWriter.write(new TextEncoder().encode(`${facts} ${dirEntry.name}\r\n`));
				} catch (e) {
					log('warning', `Could not stat file ${dirEntry.name}: ${e.message}`);
				}
			}
			await dataWriter.close();
			await send('226 Directory send OK.');
			await closeDataConnection();
			resetIdleTimeout();
		},
		'MLST': async (arg) => {
			const mlstPath = arg ? await resolvePath(arg, false) : cwd;
			const info = await Deno.stat(mlstPath);
			const mdtmString = getMdtmString(info.mtime);
			const typeFact = mlstPath === cwd ? 'cdir' : (info.isDirectory ? 'dir' : 'file');
			const facts = `Type=${typeFact};Size=${info.size};Modify=${mdtmString};`;
			const name = mlstPath.substring(mlstPath.lastIndexOf('/') + 1) || '/';
			await send(`250- Start of list for ${name}\r\n ${facts} ${name}\r\n250 End of list.`);
		},
		'STOR': async (arg) => {
			if (!canWrite()) { await send('550 Permission denied.'); return; }
			await send(`150 Ok to send data.`);
			suspendIdleTimeout();
			transferAbortController = new AbortController();

			const storDataConn = await getDataConnection();
			const filePath = await resolvePath(arg, true);

			const file = await Deno.open(filePath, {
				write: true, create: true, truncate: restOffset === 0,
			});

			if (restOffset > 0) {
				await file.seek(restOffset, Deno.SeekMode.Start);
			}

			await storDataConn.readable.pipeTo(file.writable, {signal: transferAbortController.signal});
			await send(`226 Transfer complete.`);
			restOffset = 0;
			await closeDataConnection();
			resetIdleTimeout();
		},
		'APPE': async (arg) => {
			if (!canWrite()) { await send('550 Permission denied.'); return; }
			await send(`150 Ok to send data.`);
			suspendIdleTimeout();
			transferAbortController = new AbortController();

			const storDataConn = await getDataConnection();
			const filePath = await resolvePath(arg, true);

			const file = await Deno.open(filePath, {write: true, create: true, append: true});

			await storDataConn.readable.pipeTo(file.writable, {signal: transferAbortController.signal});
			await send(`226 Transfer complete.`);
			restOffset = 0;
			await closeDataConnection();
			resetIdleTimeout();
		},
		'RETR': async (arg) => {
			await send(`150 Opening data connection for ${arg}.`);
			suspendIdleTimeout();
			transferAbortController = new AbortController();

			const retrDataConn = await getDataConnection();
			const retrFilePath = await resolvePath(arg, false);
			const retrFile = await Deno.open(retrFilePath, {read: true});
			if (restOffset > 0) {
				await retrFile.seek(restOffset, Deno.SeekMode.Start);
			}
			await retrFile.readable.pipeTo(retrDataConn.writable, {signal: transferAbortController.signal});
			await send(`226 Transfer complete.`);
			restOffset = 0;
			await closeDataConnection();
			resetIdleTimeout();
		},
		'ABOR': async () => {
			if (transferAbortController) {
				transferAbortController.abort();
				await send('426 Connection closed; transfer aborted.');
			}
			await closeDataConnection();
			await send('226 Abort successful.');
		},
		'DELE': async (arg) => {
			if (!canWrite()) { await send('550 Permission denied.'); return; }
			const deleFilePath = await resolvePath(arg, false);
			const deleStat = await Deno.stat(deleFilePath);
			if (deleStat.isDirectory) { await send('550 Cannot delete a directory with DELE.'); return; }
			await Deno.remove(deleFilePath);
			await send('250 File deleted successfully.');
		},
		'MKD': async (arg) => {
			if (!canWrite()) { await send('550 Permission denied.'); return; }
			try {
				const mkdPath = await resolvePath(arg, true);
				await Deno.mkdir(mkdPath);
				const basename = mkdPath.substring(mkdPath.lastIndexOf('/') + 1);
				await send(`257 "${basename}" directory created.`);
			} catch (e) {
				if (e instanceof Deno.errors.AlreadyExists) {
					await send('550 Directory already exists.');
				} else {
					throw e;
				}
			}
		},
		'RMD': async (arg) => {
			if (!canWrite()) { await send('550 Permission denied.'); return; }
			const rmdPath = await resolvePath(arg, false);
			try {
				await Deno.remove(rmdPath, {recursive: false});
				await send('250 Directory removed successfully.');
			} catch (e) {
				if (e instanceof Deno.errors.NotFound) {
					await send('550 Directory not found.');
				} else {
					await send('550 Remove directory operation failed (e.g., not empty).');
				}
			}
		},
		'RNFR': async (arg) => {
			if (!canWrite()) { await send('550 Permission denied.'); return; }
			renameFrom = await resolvePath(arg, false);
			await Deno.stat(renameFrom);
			await send('350 Ready for RNTO.');
		},
		'RNTO': async (arg) => {
			if (!canWrite()) { await send('550 Permission denied.'); return; }
			if (!renameFrom) { await send('503 Bad sequence of commands.'); return; }
			try {
				const renameTo = await resolvePath(arg, true);
				await Deno.rename(renameFrom, renameTo);
				await send('250 Renamed successfully.');
			} catch (e) {
				if (e instanceof Deno.errors.AlreadyExists) {
					await send('553 Requested action not taken. File name already exists.');
				} else {
					throw e;
				}
			} finally {
				renameFrom = null;
			}
		},
		'SIZE': async (arg) => {
			const sizeFilePath = await resolvePath(arg, false);
			const sizeStat = await Deno.stat(sizeFilePath);
			if (sizeStat.isDirectory) { await send('550 Can’t check size of a directory.'); return; }
			await send(`213 ${sizeStat.size}`);
		},
		'MDTM': async (arg) => {
			const mdtmFilePath = await resolvePath(arg, false);
			const mdtmStat = await Deno.stat(mdtmFilePath);
			const mdtmString = getMdtmString(mdtmStat.mtime);
			await send(`213 ${mdtmString}`);
		},
		'REST': async (arg) => {
			const offset = parseInt(arg, 10);
			if (isNaN(offset) || offset < 0) { await send('501 Invalid argument.'); return; }
			restOffset = offset;
			await send(`350 Restarting at ${offset}. Send STOR or RETR to begin transfer.`);
		},
		'OPTS': async (arg) => {
			const [option, value] = arg.split(/\s+/);
			if (option.toUpperCase() === 'UTF8') {
				if (value.toUpperCase() === 'ON') {
					await send('200 OK, UTF-8 enabled.');
				} else if (value.toUpperCase() === 'OFF') {
					await send('200 OK, UTF-8 disabled.');
				} else {
					await send('501 Unsupported parameter for OPTS UTF8.');
				}
			} else {
				await send('501 Unsupported option.');
			}
		},
		'ALLO': async () => await send('202 Command not implemented, superfluous at this site.'),
		'SITE': async (arg) => {
			if (!canWrite()) { await send('550 Permission denied.'); return; }
			const [subCmd, ...subArgs] = arg.split(/\s+/);
			if (subCmd.toUpperCase() === 'CHMOD' && subArgs.length === 2) {
				const [mode, filePath] = subArgs;
				const path = await resolvePath(filePath, false);
				const modeNum = parseInt(mode, 8);
				if (isNaN(modeNum)) {
					await send('501 Syntax error in parameters or arguments.');
				} else {
					await Deno.chmod(path, modeNum);
					await send('200 SITE CHMOD command successful.');
				}
			} else {
				await send('501 Command not implemented for that parameter.');
			}
		},
		'STAT': async (arg) => {
			let tabC = ''.padStart(4, ' ');
			if (!arg) {
				await send('211- Server status OK.');
				await send(`${tabC}Version: ALT FTP Server`);
				await send(`${tabC}TLS: ${isSecure ? 'Active' : 'Inactive'}, Data Protection: ${protectionLevel}`);
				await send(`${tabC}Logged in as: ${isAuthenticated ? user.username : 'Anonymous'}`);
				await send('211 End of status.');
			} else {
				const statPath = await resolvePath(arg, false);
				const statInfo = await Deno.stat(statPath);
				const name = statPath.substring(statPath.lastIndexOf('/') + 1) || '/';
				await send(`211- Status of ${name}:`);
				await send(`${tabC}${formatListEntry(name, statInfo)}`);
				await send('211 End of status.');
			}
		},
		'NOOP': async () => await send('200 OK.'),
		'HELP': async () => {
			const commandList = Object.keys(commands).sort();
			let response = '214- The following commands are recognized:\r\n';
			const lineLength = 8;
			let lineBuffer = [];
			for (const cmd of commandList) {
				lineBuffer.push(cmd);
				if (lineBuffer.length >= lineLength) {
					response += ` ${lineBuffer.join(' ')}\r\n`;
					lineBuffer = [];
				}
			}
			if (lineBuffer.length > 0) {
				response += ` ${lineBuffer.join(' ')}\r\n`;
			}
			response += '214 Help OK.';
			await send(response);
		},
		'QUIT': async () => await closeConnection('221 Goodbye.'),
	};

	const ip = remoteAddr.hostname;
	const attemptInfo = loginAttempts.get(ip);
	if (attemptInfo && attemptInfo.bannedUntil > Date.now()) {
		await log('warning', `[${ip}] Connection refused, IP is banned.`);
		await closeConnection('421 Too many login attempts, please try again later.');
		return;
	}

	await send('220 Deno FTP(S) Server Ready.');
	resetIdleTimeout();

	try {
		while (true) {
			const { value, done } = await reader.read().catch(() => ({ done: true }));
			if (done) break;

			buffer += new TextDecoder().decode(value);

			if (buffer.length > config.maxLineLength) {
				await log('warning', `[${remoteAddr.hostname}] Line length limit exceeded.`);
				await closeConnection('421 Line length limit exceeded, closing connection.');
				return;
			}

			let eolIndex;
			while ((eolIndex = buffer.indexOf('\r\n')) !== -1) {
				const line = buffer.substring(0, eolIndex);
				buffer = buffer.substring(eolIndex + 2);
				resetIdleTimeout();

				if (!line) continue;

				const [command, ...args] = line.split(/\s+/);
				const arg = args.join(' ');
				const commandName = command.toUpperCase();

				const commandToLog = commandName === 'PASS' ? 'PASS ****' : `${command} ${arg}`;
				await log('cmd', `[${remoteAddr.hostname}] ${isAuthenticated ? user.username : '(not-logged-in)'}> ${commandToLog}`);

				const handler = commands[commandName];
				const isPublicCommand = ['USER', 'PASS', 'QUIT', 'FEAT', 'AUTH', 'HELP', 'SYST'].includes(commandName);

				if (!isAuthenticated && !isPublicCommand) {
					await send('530 Please log in with USER and PASS.');
					continue;
				}

				try {
					if (handler) {
						await handler(arg);
						if (commandName === 'QUIT') return;
					} else {
						await send(`502 Unknown command: ${command}`);
					}
				} catch (e) {
					if (e instanceof TlsUpgradeSignal) {
						reader.releaseLock();
						writer.releaseLock();
						reader = currentConn.readable.getReader();
						writer = currentConn.writable.getWriter();
						continue;
					}
					await log('error', `[${remoteAddr.hostname}] Error processing command ${commandName}: ${e.message}`);
					if (e instanceof DataConnectionError) {
						await send('425 Can\'t open data connection.');
					} else if (e.name === 'AbortError') {
						await send('426 Connection closed; transfer aborted.');
					} else if (e instanceof Deno.errors.NotFound) {
						await send(`550 File or directory not found.`);
					} else if (e instanceof Deno.errors.PermissionDenied) {
						await send(`550 Permission denied. ${e.message}`);
					} else {
						await send(`451 Requested action aborted: local error in processing.`);
					}
					await closeDataConnection();
				}
			}
		}
	} catch (e) {
		if (e.name !== 'Interrupted' && e.name !== 'BrokenPipe') {
			await log('error', `[${remoteAddr.hostname}] Connection error: ${e.message}`);
		}
	} finally {
		await closeConnection();
		await log('info', `[${remoteAddr.hostname}] Client disconnected.`);
	}
}

for await (const conn of listener) {
	handleConnection(conn).catch(e => log('critical', `Unhandled error in connection handler: ${e.message}`));
}

#!/usr/bin/env node
// flexaccess-keys.mjs: generate and inspect FlexAccess ML-DSA-87 authentication
// keys with Node.js 24.6 or newer, or 26 or newer (the non-end-of-life releases
// with ML-DSA in node:crypto). No packages to install.
//
// Usage:
//   node flexaccess-keys.mjs generate-client-key [-o FILE [--force]] [--json]
//   node flexaccess-keys.mjs generate-server-key [-o FILE [--force]] [--json]
//   node flexaccess-keys.mjs show-client-key --private-key-file FILE [--json]
//   node flexaccess-keys.mjs show-server-key --private-key-file FILE [--json]
//
// A client's key is named by its public key ID, which a server lists among
// its authorized clients; a server's key by its server fingerprint, which its
// clients pin. Each command gives only the one its role uses.
//
// Commands, flags, and output match the flexaccess-keys binary; see
// https://github.com/flexaccessdev/flexaccess-keys/blob/main/docs/key-format.md

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
} from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { parseArgs } from "node:util";

// The oldest Node.js release with ML-DSA in node:crypto, and the short-lived
// odd-numbered line after it that is already end-of-life.
const MIN_NODE = [24, 6];
const EOL_NODE_MAJORS = new Set([25]);

const PRIVATE_PREFIX = "mldsa87-sec:";
const PUBLIC_KEY_ID_PREFIX = "mldsa87-id:";
const FINGERPRINT_PREFIX = "SHA384:";
// A private token and a public key ID end in a checksum: the first bytes of
// the SHA-384 of the token's prefix and the bytes it protects.
const CHECKSUM_LENGTH = 4;
// PKCS#8 for an ML-DSA-87 key in seed form (RFC 9881): the 32-byte seed follows.
const PKCS8_HEADER = Buffer.from("3034020100300b0609608648016503040313042280" + "20", "hex");
// A 32-byte seed and its checksum encode to exactly 48 characters.
const KEY_B64URL = /^[A-Za-z0-9_-]{48}$/;
// A SHA-384 hash is 48 bytes, which encode to exactly 64 characters.
const HASH_B64URL = /^[A-Za-z0-9_-]{64}$/;
// The hash and its checksum encode to 70 characters; the last one carries
// four zero bits.
const ID_B64URL = /^[A-Za-z0-9_-]{69}[AQgw]$/;

const USAGE = `Manage shared FlexAccess ML-DSA-87 authentication keys (requires Node.js 24.6+ or 26+)

Usage:
  flexaccess-keys.mjs generate-client-key [-o FILE [--force]] [--json]
  flexaccess-keys.mjs generate-server-key [-o FILE [--force]] [--json]
  flexaccess-keys.mjs show-client-key --private-key-file FILE [--json]
  flexaccess-keys.mjs show-server-key --private-key-file FILE [--json]

generate-client-key: generate a client's ML-DSA-87 authentication private key,
                     with the public key ID a server lists among its
                     authorized clients
generate-server-key: generate a server's ML-DSA-87 authentication private key,
                     with the server fingerprint its clients pin
  -o, --output FILE    Path where the private key file is saved ("-" means stdout)
      --force          Overwrite an existing output file
      --json           Print the public key ID (client) or server
                       fingerprint (server) and the private key as JSON

show-client-key: print a client private key file's public key ID, to add to a
                 server's authorized-clients file
show-server-key: print a server private key file's server fingerprint, for its
                 clients to pin
      --private-key-file FILE  Path to the ML-DSA-87 authentication private key file
      --json                   Print the public key ID (client) or server
                               fingerprint (server) as JSON
`;

class CliError extends Error {}

// Whitespace as the reference parser (Rust's `char::is_whitespace`) sees it:
// Unicode White_Space. JavaScript's \s differs: it adds U+FEFF (a byte-order
// mark) and lacks U+0085.
const WHITESPACE = "\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const TRIM = new RegExp(`^[${WHITESPACE}]+|[${WHITESPACE}]+$`, "g");
const HAS_WHITESPACE = new RegExp(`[${WHITESPACE}]`);
const trim = (text) => text.replace(TRIM, "");
const hasWhitespace = (text) => HAS_WHITESPACE.test(text);

function expandTilde(path) {
  if (path === "~") return homedir();
  if (path.startsWith("~/")) return join(homedir(), path.slice(2));
  return path;
}

// A checksummed token: the prefix, then the payload and its checksum as one
// run of unpadded base64url.
function checkedToken(prefix, payload) {
  const checksum = createHash("sha384")
    .update(prefix)
    .update(payload)
    .digest()
    .subarray(0, CHECKSUM_LENGTH);
  return prefix + Buffer.concat([payload, checksum]).toString("base64url");
}

// The bytes a checksummed token protects. The errors never echo the token: it
// may be a private key.
function checkedPayload(token, prefix, pattern, length, what, invalid) {
  const encoded = token.slice(prefix.length);
  if (!pattern.test(encoded)) {
    const characters = Math.ceil(((length + CHECKSUM_LENGTH) * 4) / 3);
    throw invalid(
      `${what} must be ${characters} base64url characters encoding ${length} bytes ` +
        `and a ${CHECKSUM_LENGTH}-byte checksum`,
    );
  }
  const payload = Buffer.from(encoded, "base64url").subarray(0, length);
  if (checkedToken(prefix, payload) !== token) {
    throw invalid(`${what} checksum does not match: check it for a mistyped character`);
  }
  return payload;
}

// The SHA-384 of the raw public key, written two ways: with a checksum after
// PUBLIC_KEY_ID_PREFIX as the public key ID a server's authorized-clients
// file holds, and after FINGERPRINT_PREFIX as the server fingerprint clients
// pin.
function keyIds(publicB64) {
  const hash = createHash("sha384").update(Buffer.from(publicB64, "base64url")).digest();
  return {
    publicKeyId: checkedToken(PUBLIC_KEY_ID_PREFIX, hash),
    fingerprint: FINGERPRINT_PREFIX + hash.toString("base64url"),
  };
}

// A key file for `role`, "client" or "server", holding the one name of the
// key that role uses: a client's public key ID or a server's fingerprint.
function keyFile(role, created, ids, privateToken) {
  const [explanation, name] =
    role === "client"
      ? [
          "# Public key ID: to authorize this client, add this line to a server's\n" +
            "# authorized-clients file, optionally followed by a space and a comment\n" +
            '# naming the client (such as "alice laptop").\n',
          ids.publicKeyId,
        ]
      : ["# Server fingerprint: this server's clients pin this line.\n", ids.fingerprint];
  return (
    `# ML-DSA-87 ${role} authentication key\n` +
    `# Created: ${rfc3339Utc(created)}\n` +
    "#\n" +
    explanation +
    `${name}\n` +
    "#\n" +
    "# Private key, keep secret:\n" +
    `${privateToken}\n`
  );
}

function derivePublic(seed) {
  const der = Buffer.concat([PKCS8_HEADER, seed]);
  const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  return createPublicKey(privateKey).export({ format: "jwk" }).pub;
}

function rfc3339Utc(date) {
  return date.toISOString().replace(/\.\d+Z$/, "Z");
}

// Create a new file (never an existing one) and flush it to disk before
// returning, so a crash cannot leave a truncated key behind. The creation mode
// is filtered by the umask, so set 0600 explicitly afterwards.
function writeNewFile(path, content) {
  writeFileSync(path, content, { flag: "wx", mode: 0o600, flush: true });
  chmodSync(path, 0o600);
}

// Created with mode 0600, never overwritten unless forced; forced overwrites
// replace the target atomically via a temporary file.
function writePrivateKeyFile(path, content, force) {
  const fail = (error) =>
    new CliError(`Failed to write private key file ${path}: ${error.message}`);
  try {
    mkdirSync(dirname(path), { recursive: true });
  } catch (error) {
    throw fail(error);
  }
  if (!force) {
    try {
      writeNewFile(path, content);
    } catch (error) {
      if (error.code === "EEXIST") {
        throw new CliError(`File already exists: ${path}. Use --force to overwrite.`);
      }
      throw fail(error);
    }
    return;
  }
  const temp = join(
    dirname(path),
    `.${basename(path)}.${randomBytes(8).toString("base64url")}.tmp`,
  );
  try {
    writeNewFile(temp, content);
    renameSync(temp, path);
  } catch (error) {
    try {
      unlinkSync(temp);
    } catch {}
    throw fail(error);
  }
}

function parse(args, options) {
  try {
    return parseArgs({ args, options, allowPositionals: true, strict: true });
  } catch (error) {
    throw new CliError(error.message);
  }
}

function generateKey(role, args) {
  const { values, positionals } = parse(args, {
    output: { type: "string", short: "o" },
    force: { type: "boolean" },
    json: { type: "boolean" },
    help: { type: "boolean", short: "h" },
  });
  if (values.help) return void process.stdout.write(USAGE);
  if (positionals.length > 0) throw new CliError(`unexpected argument '${positionals[0]}'`);
  if (values.force && values.output === undefined) throw new CliError("--force requires --output");
  if (values.json && values.output !== undefined) {
    throw new CliError("--json cannot be used with --output");
  }

  // The JWK `priv` of an ML-DSA key is its 32-byte seed, and `pub` its raw
  // public key, both as unpadded base64url.
  const { privateKey } = generateKeyPairSync("ml-dsa-87");
  const { priv: seed, pub: publicB64 } = privateKey.export({ format: "jwk" });
  const ids = keyIds(publicB64);
  const privateToken = checkedToken(PRIVATE_PREFIX, Buffer.from(seed, "base64url"));

  if (values.json) {
    // Fields in the binary's order, which sorts them.
    console.log(
      JSON.stringify(
        role === "client"
          ? { private_key: privateToken, public_key_id: ids.publicKeyId }
          : { fingerprint: ids.fingerprint, private_key: privateToken },
      ),
    );
    return;
  }

  const content = keyFile(role, new Date(), ids, privateToken);
  if (values.output === undefined || values.output === "-") {
    process.stdout.write(content);
  } else {
    writePrivateKeyFile(expandTilde(values.output), content, Boolean(values.force));
  }
}

function showKey(role, args) {
  const { values, positionals } = parse(args, {
    "private-key-file": { type: "string" },
    json: { type: "boolean" },
    help: { type: "boolean", short: "h" },
  });
  if (values.help) return void process.stdout.write(USAGE);
  if (positionals.length > 0) throw new CliError(`unexpected argument '${positionals[0]}'`);
  if (values["private-key-file"] === undefined) {
    throw new CliError(
      "the following required arguments were not provided: --private-key-file <FILE>",
    );
  }

  const path = expandTilde(values["private-key-file"]);
  let content;
  try {
    content = readFileSync(path);
  } catch (error) {
    throw new CliError(`Failed to read private key file ${path}: ${error.message}`);
  }
  try {
    content = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(content);
  } catch {
    throw new CliError(
      `Failed to read private key file ${path}: stream did not contain valid UTF-8`,
    );
  }
  const invalid = (message) =>
    new CliError(`Invalid authentication private key in ${path}: ${message}`);

  // Besides `#` lines and blank lines, a key file holds exactly one private
  // key line and at most one public key ID line and one fingerprint line, in
  // any order.
  const kinds = [
    [PRIVATE_PREFIX, "private key"],
    [PUBLIC_KEY_ID_PREFIX, "public key ID"],
    [FINGERPRINT_PREFIX, "server fingerprint"],
  ];
  const found = {};
  for (const line of content.split("\n").map(trim)) {
    if (!line || line.startsWith("#")) continue;
    // Never echo an unrecognized line: it may be a mangled secret.
    const kind = kinds.find(([prefix]) => line.startsWith(prefix))?.[1];
    if (kind === undefined) {
      throw invalid(
        `a line is none of a '${PRIVATE_PREFIX}' private key, a ` +
          `'${PUBLIC_KEY_ID_PREFIX}' public key ID or a ` +
          `'${FINGERPRINT_PREFIX}' fingerprint`,
      );
    }
    if (found[kind] !== undefined) throw invalid(`multiple ${kind} lines`);
    found[kind] = line;
  }
  const privateLine = found["private key"];
  if (privateLine === undefined) {
    throw new CliError(`No authentication private key found in ${path}`);
  }
  const seed = checkedPayload(privateLine, PRIVATE_PREFIX, KEY_B64URL, 32, "Private key", invalid);
  const ids = keyIds(derivePublic(seed));

  const checks = [
    ["public key ID", ids.publicKeyId],
    ["server fingerprint", ids.fingerprint],
  ];
  for (const [kind, expected] of checks) {
    const line = found[kind];
    if (line === undefined) continue;
    if (hasWhitespace(line)) throw invalid(`the ${kind} line must hold nothing else`);
    if (kind === "public key ID") {
      checkedPayload(line, PUBLIC_KEY_ID_PREFIX, ID_B64URL, 48, "Public key ID", invalid);
    } else if (!HASH_B64URL.test(line.slice(FINGERPRINT_PREFIX.length))) {
      throw invalid("Key fingerprint must be 64 base64url characters encoding 48 bytes");
    }
    if (line !== expected) {
      throw invalid(
        `${kind} line ${line} does not match the private key, whose ${kind} is ${expected}`,
      );
    }
  }

  if (role === "client") {
    console.log(
      values.json ? JSON.stringify({ public_key_id: ids.publicKeyId }) : ids.publicKeyId,
    );
  } else {
    console.log(values.json ? JSON.stringify({ fingerprint: ids.fingerprint }) : ids.fingerprint);
  }
}

function main(argv) {
  const [command, ...args] = argv;
  switch (command) {
    case "generate-client-key":
      return generateKey("client", args);
    case "generate-server-key":
      return generateKey("server", args);
    case "show-client-key":
      return showKey("client", args);
    case "show-server-key":
      return showKey("server", args);
    case "-h":
    case "--help":
    case "help":
      return void process.stdout.write(USAGE);
    case undefined:
      process.stderr.write(USAGE);
      process.exitCode = 2;
      return;
    default:
      process.stderr.write(USAGE);
      throw new CliError(`unrecognized subcommand '${command}'`);
  }
}

// Set exitCode rather than calling process.exit() so buffered stdout/stderr
// (for example when piped) is always written out before Node exits.
const [nodeMajor, nodeMinor] = process.versions.node.split(".").map(Number);
const tooOld = nodeMajor < MIN_NODE[0] || (nodeMajor === MIN_NODE[0] && nodeMinor < MIN_NODE[1]);
if (tooOld || EOL_NODE_MAJORS.has(nodeMajor)) {
  console.error(
    `Error: Node.js ${process.version} is end-of-life or has no ML-DSA support; ` +
      `use Node.js ${MIN_NODE.join(".")} or newer, or 26 or newer`,
  );
  process.exitCode = 1;
} else {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    if (!(error instanceof CliError)) throw error;
    console.error(`Error: ${error.message}`);
    process.exitCode = 1;
  }
}

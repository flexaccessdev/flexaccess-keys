#!/usr/bin/env node
// flexaccess-keys.mjs: generate and inspect FlexAccess ML-DSA-87 authentication
// keys with Node.js 24.6 or newer, or 26 or newer (the non-end-of-life releases
// with ML-DSA in node:crypto). No packages to install.
//
// Usage:
//   node flexaccess-keys.mjs generate-auth-key [-o FILE [--force]] [--json]
//   node flexaccess-keys.mjs show-auth-key --private-key-file FILE [--json]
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
const FINGERPRINT_PREFIX = "SHA384:";
// PKCS#8 for an ML-DSA-87 key in seed form (RFC 9881): the 32-byte seed follows.
const PKCS8_HEADER = Buffer.from("3034020100300b0609608648016503040313042280" + "20", "hex");
// 32 bytes encode to 43 characters; the last one carries two zero bits.
const KEY_B64URL = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
// A SHA-384 hash is 48 bytes, which encode to exactly 64 characters.
const FINGERPRINT_B64URL = /^[A-Za-z0-9_-]{64}$/;

const USAGE = `Manage shared FlexAccess ML-DSA-87 authentication keys (requires Node.js 24.6+ or 26+)

Usage:
  flexaccess-keys.mjs generate-auth-key [-o FILE [--force]] [--json]
  flexaccess-keys.mjs show-auth-key --private-key-file FILE [--json]

generate-auth-key: generate an ML-DSA-87 authentication private key
  -o, --output FILE    Path where the private key file is saved ("-" means stdout)
      --force          Overwrite an existing output file
      --json           Print the fingerprint and private key as JSON

show-auth-key: print a private key file's fingerprint: its authorized-keys
entry, and what a peer pins
      --private-key-file FILE  Path to the ML-DSA-87 authentication private key file
      --json                   Print the fingerprint as JSON
`;

class CliError extends Error {}

// String#trim also strips U+FEFF (a byte-order mark), which the reference
// parser does not treat as whitespace; trim only real whitespace.
const trim = (text) => text.replace(/^[^\S\uFEFF]+|[^\S\uFEFF]+$/g, "");
const hasWhitespace = (text) => /[^\S\uFEFF]/.test(text);

function expandTilde(path) {
  if (path === "~") return homedir();
  if (path.startsWith("~/")) return join(homedir(), path.slice(2));
  return path;
}

function fingerprintOf(publicB64) {
  const hash = createHash("sha384").update(Buffer.from(publicB64, "base64url"));
  return FINGERPRINT_PREFIX + hash.digest("base64url");
}

function keyFile(created, fingerprint, seed) {
  return (
    "# ML-DSA-87 authentication key\n" +
    `# Created: ${rfc3339Utc(created)}\n` +
    "#\n" +
    "# Fingerprint: to authorize this key, add this line to a server's\n" +
    "# authorized-keys file, optionally followed by a space and a comment naming\n" +
    '# the key (such as "alice laptop"). To pin this key, use the fingerprint.\n' +
    `${fingerprint}\n` +
    "#\n" +
    "# Private key, keep secret:\n" +
    `${PRIVATE_PREFIX}${seed}\n`
  );
}

function derivePublic(seedB64) {
  const der = Buffer.concat([PKCS8_HEADER, Buffer.from(seedB64, "base64url")]);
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

function generateAuthKey(args) {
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

  // The JWK `priv` of an ML-DSA key is its 32-byte seed; both fields are
  // already unpadded base64url, the token encoding.
  const { privateKey } = generateKeyPairSync("ml-dsa-87");
  const { priv: seed, pub: publicB64 } = privateKey.export({ format: "jwk" });
  const fingerprint = fingerprintOf(publicB64);

  if (values.json) {
    console.log(JSON.stringify({ fingerprint, private_key: PRIVATE_PREFIX + seed }));
    return;
  }

  const content = keyFile(new Date(), fingerprint, seed);
  if (values.output === undefined || values.output === "-") {
    process.stdout.write(content);
  } else {
    writePrivateKeyFile(expandTilde(values.output), content, Boolean(values.force));
  }
}

function showAuthKey(args) {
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
  // key line and at most one fingerprint line, in either order.
  const found = { "private key": undefined, fingerprint: undefined };
  for (const line of content.split("\n").map(trim)) {
    if (!line || line.startsWith("#")) continue;
    // Never echo an unrecognized line: it may be a mangled secret.
    let kind;
    if (line.startsWith(PRIVATE_PREFIX)) kind = "private key";
    else if (line.startsWith(FINGERPRINT_PREFIX)) kind = "fingerprint";
    else {
      throw invalid(
        `a line is neither a '${PRIVATE_PREFIX}' private key nor a ` +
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
  const seed = privateLine.slice(PRIVATE_PREFIX.length);
  if (!KEY_B64URL.test(seed)) {
    throw invalid("ML-DSA-87 private key must be 43 base64url characters encoding 32 bytes");
  }
  const fingerprint = fingerprintOf(derivePublic(seed));

  const fingerprintLine = found.fingerprint;
  if (fingerprintLine !== undefined) {
    if (hasWhitespace(fingerprintLine)) {
      throw invalid("the fingerprint line must hold only the fingerprint");
    }
    if (!FINGERPRINT_B64URL.test(fingerprintLine.slice(FINGERPRINT_PREFIX.length))) {
      throw invalid("Key fingerprint must be 64 base64url characters encoding 48 bytes");
    }
    if (fingerprintLine !== fingerprint) {
      throw invalid(
        `fingerprint line ${fingerprintLine} does not match the private key, whose ` +
          `fingerprint is ${fingerprint}`,
      );
    }
  }

  console.log(values.json ? JSON.stringify({ fingerprint }) : fingerprint);
}

function main(argv) {
  const [command, ...args] = argv;
  switch (command) {
    case "generate-auth-key":
      return generateAuthKey(args);
    case "show-auth-key":
      return showAuthKey(args);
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

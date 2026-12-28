import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const NODE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ROOT = path.resolve(NODE_DIR, "..", "..");
const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));

const source = readJson(path.join(NODE_DIR, "package.json"));
const platforms = () => readJson(path.join(NODE_DIR, "npm", "platforms.json"));

function run(cmd, args, options = {}) {
  return spawnSync(cmd, args, { encoding: "utf8", timeout: 120000, ...options });
}

function ok(cmd, args, options) {
  const res = run(cmd, args, options);
  assert.equal(res.status, 0, `${cmd} ${args.join(" ")}\n${res.stdout}${res.stderr}`);
  return res.stdout;
}

// Stands in for the tarballs of the release build: the real addon for this host, a
// placeholder for the platforms that cannot be built here.
function releaseTarballs(dir, host, { version = source.version, addons = {} } = {}) {
  const out = path.join(dir, "tarballs");
  fs.mkdirSync(out, { recursive: true });
  for (const platform of platforms()) {
    const stage = path.join(dir, "stage", platform.label);
    fs.mkdirSync(path.join(stage, "package"), { recursive: true });
    const addon = path.join(stage, "package", "index.node");
    if (platform.label === host?.label) {
      fs.copyFileSync(path.join(NODE_DIR, "index.node"), addon);
    } else {
      fs.writeFileSync(addon, addons[platform.label] ?? `placeholder for ${platform.label}\n`);
    }
    fs.writeFileSync(
      path.join(stage, "package", "package.json"),
      JSON.stringify({ name: source.name, version }),
    );
    const name = `tendril-node-${version}-${platform.label}.tar.gz`;
    ok("tar", ["-czf", path.join(out, name), "-C", stage, "package"]);
  }
  return out;
}

const assemble = (args) => run(process.execPath, [path.join(NODE_DIR, "scripts", "assemble-npm.mjs"), ...args]);

function npm(dir, args, options) {
  const userconfig = path.join(dir, "npmrc");
  fs.writeFileSync(userconfig, "");
  return ok(
    "npm",
    [...args, "--offline", "--cache", path.join(dir, "npm-cache"), "--userconfig", userconfig],
    options,
  );
}

/** Packs one assembled directory and returns the tarball path and its file list. */
function pack(dir, packageDir) {
  const out = path.join(dir, "packed");
  fs.mkdirSync(out, { recursive: true });
  const [report] = JSON.parse(npm(dir, ["pack", packageDir, "--json", "--pack-destination", out]));
  return {
    tarball: path.join(out, report.filename),
    files: report.files.map((file) => file.path).sort(),
  };
}

function install(dir, name, tarballs) {
  const app = path.join(dir, name);
  fs.mkdirSync(app);
  fs.writeFileSync(path.join(app, "package.json"), JSON.stringify({ name, private: true }));
  npm(dir, ["install", "--no-audit", "--no-fund", ...tarballs], { cwd: app });
  return app;
}

const SMOKE = `
  const host = new tendril.Endpoint(null, "pack-host");
  const client = new tendril.Endpoint(null, "pack-client");
  try {
    const addr = await host.serveDirect("127.0.0.1:0");
    const code = host.issueCode("lan");
    const [cli, acc] = await Promise.all([
      client.pairV2Initiate(addr, code, null, "cli", "node", null),
      host.pairV2Accept(5000),
    ]);
    const { sas } = JSON.parse(cli);
    const deviceId = JSON.parse(acc).device_id;
    client.confirmPeer("pack-host", sas);
    host.confirmPeer(deviceId, sas);
    const grant = host.mintGrant(deviceId, ["notes.sync"], 3600);
    const accepting = host.acceptV2(5000);
    const session = await client.connectV2(addr, "pack-host", grant, null);
    await accepting;
    if (session.peerId !== "pack-host") throw new Error("wrong peer " + session.peerId);
    await session.close();
  } finally {
    host.close();
    client.close();
  }
  console.log("paired and connected");
`;

// The platform entry of this machine; none on musl or an unlisted CPU.
function hostPlatform() {
  if (process.platform === "linux" && !process.report.getReport().header.glibcVersionRuntime) {
    return undefined;
  }
  return platforms().find((p) => p.os === process.platform && p.cpu === process.arch);
}

function installSkip() {
  if (process.platform === "win32") return "spawns npm and tar directly";
  return !hostPlatform() && "no prebuilt package for this host";
}

test(
  "the packed main and platform packages install offline and connect",
  { skip: installSkip() },
  async (t) => {
    const platform = hostPlatform();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-node-pack-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

    const out = path.join(dir, "out");
    const tarballs = releaseTarballs(dir, platform);
    const built = assemble(["--tarballs", tarballs, "--out", out, "--version", source.version]);
    assert.equal(built.status, 0, built.stderr);

    const main = readJson(path.join(out, "node", "package.json"));
    assert.deepEqual(
      main.optionalDependencies,
      Object.fromEntries(platforms().map((p) => [`${source.name}-${p.suffix}`, source.version])),
    );
    for (const p of platforms()) {
      const manifest = readJson(path.join(out, `node-${p.suffix}`, "package.json"));
      assert.equal(manifest.name, `${source.name}-${p.suffix}`);
      assert.equal(manifest.version, source.version);
      assert.deepEqual([manifest.os, manifest.cpu, manifest.libc], [[p.os], [p.cpu], p.libc && [p.libc]]);
    }

    const packedMain = pack(dir, path.join(out, "node"));
    const packedPlatform = pack(dir, path.join(out, `node-${platform.suffix}`));
    assert.deepEqual(packedMain.files, ["LICENSE", "README.md", "index.d.ts", "index.js", "package.json"]);
    assert.deepEqual(packedPlatform.files, ["LICENSE", "README.md", "index.node", "package.json"]);

    const app = install(dir, "app", [packedMain.tarball, packedPlatform.tarball]);
    const script = (name, text) => {
      fs.writeFileSync(path.join(app, name), text);
      return ok(process.execPath, [name], { cwd: app });
    };
    const loadError = (cwd, setup = "") => {
      const code = `${setup}
        try { require("${source.name}"); } catch (err) {
          console.log(JSON.stringify({ message: err.message, cause: err.cause?.code }));
        }`;
      return JSON.parse(ok(process.execPath, ["-e", code], { cwd }));
    };

    await t.test("require and default import", () => {
      const required = `const tendril = require("${source.name}");
        if (!Object.keys(require.cache).some((file) => file.includes("node-${platform.suffix}"))) {
          throw new Error("the addon did not come from the platform package");
        }
        (async () => {${SMOKE}})().catch((err) => { console.error(err); process.exit(1); });`;
      assert.match(script("require.cjs", required), /paired and connected/);
      const imported = `import tendril from "${source.name}";\n${SMOKE}`;
      assert.match(script("import.mjs", imported), /paired and connected/);
    });

    await t.test("named import", () => {
      const named = `import { Endpoint, isRefusedError } from "${source.name}";
        if (typeof isRefusedError !== "function") throw new Error("no isRefusedError");
        const tendril = { Endpoint };
        ${SMOKE}`;
      assert.match(script("named.mjs", named), /paired and connected/);
    });

    await t.test("a missing platform package", () => {
      // As `--omit=optional` leaves it: the main package without any platform package.
      const bare = install(dir, "bare", ["--omit=optional", packedMain.tarball]);
      const { message, cause } = loadError(bare);
      assert.equal(cause, "MODULE_NOT_FOUND");
      assert.ok(message.includes(`${process.platform}-${process.arch}`), message);
      assert.ok(message.includes(`${source.name}-${platform.suffix}`), message);
      assert.match(message, /--omit=optional/);
    });

    await t.test("an unsupported platform", () => {
      const { message } = loadError(
        app,
        `Object.defineProperty(process, "platform", { value: "darwin" });
         Object.defineProperty(process, "arch", { value: "x64" });`,
      );
      assert.match(message, /no native addon for darwin-x64/);
      assert.match(message, /glibc 2\.34 or later/);
      for (const p of platforms()) {
        assert.ok(message.includes(`${p.os}-${p.cpu}`), message);
      }
    });

    // Last: it breaks the installed addon.
    await t.test("an addon that does not load", () => {
      const addon = path.join(app, "node_modules", `${source.name}-${platform.suffix}`, "index.node");
      fs.writeFileSync(addon, "not an addon\n");
      const { message, cause } = loadError(app);
      assert.equal(cause, "ERR_DLOPEN_FAILED");
      assert.ok(message.includes(`${source.name}-${platform.suffix} failed to load`), message);
      assert.ok(message.includes("index.node"), message);
      assert.match(message, /glibc 2\.34 or later/);
      assert.doesNotMatch(message, /--omit=optional/);
    });
  },
);

test("ESM named imports cover every public export", async () => {
  // Cancellation plumbing of the loader, left out of index.d.ts on purpose.
  const internal = ["NativeStream", "cancelCall", "registerCancel", "releaseCancel"];
  const esm = await import("../index.js");
  const named = Object.keys(esm).filter((name) => name !== "default" && name !== "module.exports");
  const exported = Object.keys(createRequire(import.meta.url)("../index.js"));
  const types = fs.readFileSync(path.join(NODE_DIR, "index.d.ts"), "utf8");
  const declared = [...types.matchAll(/^export (?:declare )?(?:function|class|const|enum) (\w+)/gm)];
  assert.deepEqual(named.sort(), exported.filter((name) => !internal.includes(name)).sort());
  assert.deepEqual(named, declared.map((match) => match[1]).sort());
});

test(
  "--max-glibc refuses a Linux addon that needs a newer glibc",
  { skip: process.platform === "win32" && "spawns tar directly" },
  (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-node-glibc-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    // The version names as an ELF string table holds them.
    const symbols = (...versions) => `${versions.map((v) => `\0GLIBC_${v}`).join("")}\0GLIBCXX_3.4.99\0`;
    const gate = (tarballs, out, ...flags) =>
      assemble(["--tarballs", tarballs, "--out", path.join(dir, out), ...flags]);

    const within = releaseTarballs(path.join(dir, "within"), null, {
      addons: {
        "linux-x86_64": symbols("2.2.5", "2.4", "2.34"),
        "linux-arm64": symbols("2.17"),
        // Only Linux addons are scanned.
        "darwin-arm64": symbols("2.99"),
      },
    });
    const passed = gate(within, "a", "--max-glibc", "2.34");
    assert.equal(passed.status, 0, passed.stderr);

    for (const label of ["linux-x86_64", "linux-arm64"]) {
      const addons = { [label]: symbols("2.17", "2.39", "2.34") };
      const beyond = releaseTarballs(path.join(dir, label), null, { addons });
      const refused = gate(beyond, `${label}-out`, "--max-glibc", "2.34");
      assert.equal(refused.status, 1, refused.stderr);
      assert.match(refused.stderr, new RegExp(`${label}.*GLIBC_2\\.39.*2\\.34`));
      assert.ok(!fs.existsSync(path.join(dir, `${label}-out`)));
      const unchecked = gate(beyond, `${label}-unchecked`);
      assert.equal(unchecked.status, 0, unchecked.stderr);
    }

    const malformed = gate(within, "b", "--max-glibc", "latest");
    assert.equal(malformed.status, 1, malformed.stderr);
    assert.match(malformed.stderr, /latest/);
  },
);

test(
  "assembly refuses versions that do not agree",
  { skip: process.platform === "win32" && "spawns tar directly" },
  (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tendril-node-pack-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

    const stale = releaseTarballs(path.join(dir, "stale"), null, { version: "0.0.1" });
    const addon = assemble(["--tarballs", stale, "--out", path.join(dir, "a")]);
    assert.equal(addon.status, 1, addon.stderr);
    assert.match(addon.stderr, /0\.0\.1/);

    const good = releaseTarballs(path.join(dir, "good"), null);
    const tag = assemble(["--tarballs", good, "--out", path.join(dir, "b"), "--version", "9.9.9"]);
    assert.equal(tag.status, 1, tag.stderr);
    assert.match(tag.stderr, /9\.9\.9/);

    fs.rmSync(path.join(good, `tendril-node-${source.version}-darwin-arm64.tar.gz`));
    const absent = assemble(["--tarballs", good, "--out", path.join(dir, "c")]);
    assert.equal(absent.status, 1, absent.stderr);
    assert.match(absent.stderr, /darwin-arm64/);
  },
);

test("the platform list matches the release build", () => {
  const workflow = fs.readFileSync(path.join(ROOT, ".github", "workflows", "release.yml"), "utf8");
  const job = workflow.slice(workflow.indexOf("\n  build-node:"), workflow.indexOf("\n  build-python-wheels:"));
  const labels = [...job.matchAll(/^\s+label: (\S+)$/gm)].map((match) => match[1]);
  assert.deepEqual(platforms().map((p) => p.label).sort(), labels.sort());
});

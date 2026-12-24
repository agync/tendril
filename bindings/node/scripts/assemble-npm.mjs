// Assembles the npm package directories from the addon tarballs of a release build:
//   <out>/node            @tendril-sdk/node, loader and types
//   <out>/node-<suffix>   one addon package per entry of npm/platforms.json
// It only writes directories; packing and publishing are left to npm. --max-glibc refuses a
// Linux addon that names a newer glibc version than the one given.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const NODE_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const LICENSE = path.resolve(NODE_DIR, "..", "..", "LICENSE");

function fail(message) {
  console.error(`assemble-npm: ${message}`);
  process.exit(1);
}

const read = (file) => fs.readFileSync(path.join(NODE_DIR, file), "utf8");
const writeJson = (file, value) => fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);

const { values } = parseArgs({
  options: {
    tarballs: { type: "string" },
    out: { type: "string" },
    version: { type: "string" },
    "max-glibc": { type: "string" },
  },
});
if (!values.tarballs || !values.out) {
  fail("usage: assemble-npm.mjs --tarballs <dir> --out <empty dir> [--version <tag version>] [--max-glibc <x.y>]");
}

const maxGlibc = values["max-glibc"];
if (maxGlibc !== undefined && !/^\d+\.\d+$/.test(maxGlibc)) {
  fail(`--max-glibc takes a version such as 2.34, not ${maxGlibc}`);
}

const newerFirst = (a, b) => {
  const [x, y] = [a, b].map((version) => version.split(".").map(Number));
  return y[0] - x[0] || y[1] - x[1] || (y[2] ?? 0) - (x[2] ?? 0);
};

/** The highest `GLIBC_x.y` version name in an addon, or undefined when it names none. */
function requiredGlibc(addon) {
  const found = [];
  for (let at = addon.indexOf("GLIBC_"); at !== -1; at = addon.indexOf("GLIBC_", at + 1)) {
    const match = /^GLIBC_(\d+(?:\.\d+)+)/.exec(addon.toString("latin1", at, at + 24));
    if (match) found.push(match[1]);
  }
  return found.sort(newerFirst)[0];
}

const source = JSON.parse(read("package.json"));
const { version } = source;
const cargo = /^\[package\]$[\s\S]*?^version = "([^"]+)"$/m.exec(read("Cargo.toml"))?.[1];
if (cargo !== version) {
  fail(`Cargo.toml is at ${cargo}, package.json at ${version}`);
}
if (values.version !== undefined && values.version !== version) {
  fail(`expected version ${values.version}, package.json is at ${version}`);
}

// Every input is checked before anything is written.
const inputs = fs.readdirSync(values.tarballs);
const platforms = JSON.parse(read("npm/platforms.json")).map((platform) => {
  const found = inputs.filter(
    (file) => file.startsWith("tendril-node-") && file.endsWith(`-${platform.label}.tar.gz`),
  );
  if (found.length !== 1) {
    fail(`need exactly one tendril-node-*-${platform.label}.tar.gz, found ${found.length}`);
  }
  const tarball = path.join(values.tarballs, found[0]);
  const manifest = execFileSync("tar", ["-xzOf", tarball, "package/package.json"], { encoding: "utf8" });
  const built = JSON.parse(manifest).version;
  if (built !== version) {
    fail(`${found[0]} was built at ${built}, package.json is at ${version}`);
  }
  if (maxGlibc !== undefined && platform.os === "linux") {
    const addon = execFileSync("tar", ["-xzOf", tarball, "package/index.node"], { maxBuffer: 2 ** 30 });
    const required = requiredGlibc(addon);
    if (required !== undefined && newerFirst(required, maxGlibc) < 0) {
      fail(`${found[0]} requires GLIBC_${required}, newer than the ${maxGlibc} floor`);
    }
  }
  return { ...platform, tarball };
});

if (fs.existsSync(values.out) && fs.readdirSync(values.out).length > 0) {
  fail(`${values.out} is not empty`);
}

const shared = {
  homepage: source.homepage,
  repository: source.repository,
  publishConfig: source.publishConfig,
  license: source.license,
  engines: source.engines,
};

function packageDir(name) {
  const dir = path.join(values.out, name);
  fs.mkdirSync(dir, { recursive: true });
  fs.copyFileSync(LICENSE, path.join(dir, "LICENSE"));
  return dir;
}

const optionalDependencies = {};
for (const { suffix, os, cpu, libc, tarball } of platforms) {
  const name = `${source.name}-${suffix}`;
  const dir = packageDir(`node-${suffix}`);
  execFileSync("tar", ["-xzf", tarball, "-C", dir, "--strip-components=1", "package/index.node"]);
  writeJson(path.join(dir, "package.json"), {
    name,
    version,
    description: `Prebuilt ${source.name} addon for ${os} ${cpu}.`,
    ...shared,
    os: [os],
    cpu: [cpu],
    ...(libc && { libc: [libc] }),
    main: "index.node",
    files: ["index.node"],
  });
  fs.writeFileSync(
    path.join(dir, "README.md"),
    `# ${name}\n\nThe prebuilt native addon of \`${source.name}\` for ${os} ${cpu}${libc ? ` (${libc})` : ""}. ` +
      `Install \`${source.name}\`; npm picks this package itself.\n`,
  );
  optionalDependencies[name] = version;
}

const main = packageDir("node");
for (const file of ["index.js", "index.d.ts", "README.md"]) {
  fs.copyFileSync(path.join(NODE_DIR, file), path.join(main, file));
}
writeJson(path.join(main, "package.json"), {
  name: source.name,
  version,
  description: source.description,
  ...shared,
  main: source.main,
  types: source.types,
  files: ["index.js", "index.d.ts"],
  optionalDependencies,
});

console.log(`assembled ${source.name} ${version} and ${platforms.length} platform packages in ${values.out}`);

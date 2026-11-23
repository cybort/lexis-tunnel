import fs from "node:fs";
import net from "node:net";
import dgram from "node:dgram";
import dns from "node:dns";
import child_process from "node:child_process";

function block(obj, name) {
  const orig = obj[name];
  if (typeof orig !== "function") return;
  obj[name] = function tripwireBlocked(...args) {
    const err = new Error(`TRIPWIRE:${name}`);
    throw err;
  };
}

for (const name of ["writeFileSync", "writeFile", "chmodSync", "chmod", "mkdirSync", "mkdir", "appendFileSync", "appendFile", "renameSync", "unlinkSync", "rmSync", "rmdirSync", "copyFileSync", "createWriteStream"]) {
  block(fs, name);
}
block(net, "createServer");
block(net, "connect");
block(net, "createConnection");
block(dgram, "createSocket");
block(dns, "lookup");
block(dns, "resolve");
block(dns, "resolve4");
block(dns, "resolve6");
block(dns.promises, "lookup");
block(child_process, "spawn");
block(child_process, "spawnSync");
block(child_process, "exec");
block(child_process, "execSync");
block(child_process, "execFile");
block(child_process, "execFileSync");
block(child_process, "fork");

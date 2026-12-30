import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const image = process.argv[2];
const arch = process.argv[3];
const expectedMachines = {
  amd64: 0x003e, // EM_X86_64
  arm64: 0x00b7, // EM_AARCH64
};

if (!image || !Object.hasOwn(expectedMachines, arch)) {
  console.error('Usage: node scripts/verify-image-arch.mjs <image> <amd64|arm64>');
  process.exit(1);
}

const actualPlatform = execFileSync('docker', ['image', 'inspect', '--format', '{{.Os}}/{{.Architecture}}', image], { encoding: 'utf8' }).trim();
const wantPlatform = `linux/${arch}`;
if (actualPlatform !== wantPlatform) {
  throw new Error(`${image}: image metadata platform is ${actualPlatform}, want ${wantPlatform}`);
}

const directory = mkdtempSync(join(tmpdir(), 'verify-arch-'));
try {
  const tarPath = join(directory, 'image.tar');
  const extractDir = join(directory, 'extract');
  const outDir = join(directory, 'out');
  execFileSync('docker', ['save', '-o', tarPath, image], { stdio: 'inherit' });
  execFileSync('mkdir', ['-p', extractDir, outDir]);
  execFileSync('tar', ['-xf', tarPath, '-C', extractDir]);

  const candidates = [];
  const walk = dir => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.tar') || dir.includes('blobs')) candidates.push(full);
    }
  };
  walk(extractDir);

  const serverPath = join(outDir, 'server');
  for (const candidate of candidates) {
    try {
      execFileSync('tar', ['-xf', candidate, '-C', outDir, 'server'], { stdio: 'ignore' });
      if (existsSync(serverPath)) break;
    } catch {
      // Not the layer containing /server.
    }
  }
  if (!existsSync(serverPath)) {
    throw new Error(`${image}: could not locate /server binary in saved image tar`);
  }

  const header = readFileSync(serverPath).subarray(0, 20);
  if (header.length < 20 || header[0] !== 0x7f || header[1] !== 0x45 || header[2] !== 0x4c || header[3] !== 0x46) {
    throw new Error(`${image}: /server is not a valid ELF binary`);
  }
  const machine = header.readUInt16LE(18);
  if (machine !== expectedMachines[arch]) {
    throw new Error(`${image}: /server ELF e_machine=0x${machine.toString(16)}, want 0x${expectedMachines[arch].toString(16)} (${arch})`);
  }
  console.log(`${image}: verified ${wantPlatform} (ELF e_machine=0x${machine.toString(16)})`);
} finally {
  rmSync(directory, { recursive: true, force: true });
}

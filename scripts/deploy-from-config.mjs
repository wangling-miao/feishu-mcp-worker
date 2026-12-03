import { readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';

if (process.env.CLOUDFLARE_ZONE_ID) {
  await import('./deploy.mjs');
} else {
  const config = JSON.parse(await readFile(new URL('../wrangler.json', import.meta.url), 'utf8'));
  const database = config.d1_databases.find(({ binding }) => binding === 'DB');
  if (!database?.database_id || database.database_id === '00000000-0000-0000-0000-000000000000') {
    throw new Error('Select a D1 database in the Cloudflare deployment wizard or in wrangler.json.');
  }

  const build = spawnSync(process.execPath, ['scripts/build.mjs'], { stdio: 'inherit' });
  if (build.status !== 0) throw build.error || new Error('Worker build failed');

  const npx = process.platform === 'win32' ? 'npx.cmd' : 'npx';
  for (const args of [['d1', 'execute', 'DB', '--remote', '--file=src/schema.sql', '--yes'], ['deploy']]) {
    const result = spawnSync(npx, ['--yes', 'wrangler@4', ...args], { stdio: 'inherit' });
    if (result.status !== 0) throw result.error || new Error(`wrangler ${args.join(' ')} failed`);
  }
}

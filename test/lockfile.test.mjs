import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  LockfileError,
  buildLockfile,
  validateLockfile,
  writeLockfile,
  readLockfile,
} from '../src/lockfile.mjs';
import {
  buildLockfileDoc,
  withTempDir,
  writeTempLockfile,
} from './helpers.mjs';

describe('lockfile', () => {
  it('accepts a valid lockfileVersion 1 document', () => {
    const doc = buildLockfileDoc();
    assert.equal(validateLockfile(doc).lockfileVersion, 1);
    assert.equal(doc.canonical_schema_version, 'v1-jcs-rfc8785');
    assert.ok(doc.approved_at);
    assert.ok(doc.approved_by);
    assert.ok(doc.endpoints[0].full_digest);
    assert.ok(doc.endpoints[0].tool_digests.search);
    assert.deepEqual(doc.endpoints[0].blind_spots, []);
  });

  it('rejects invalid lockfiles with LockfileError', () => {
    assert.throws(
      () => validateLockfile({ lockfileVersion: 99 }),
      (err) => err instanceof LockfileError && /lockfileVersion/.test(err.message),
    );
    assert.throws(
      () =>
        validateLockfile({
          ...buildLockfileDoc(),
          approved_by: '',
        }),
      /approved_by/,
    );
    assert.throws(
      () =>
        validateLockfile({
          ...buildLockfileDoc(),
          endpoints: [
            {
              ...buildLockfileDoc().endpoints[0],
              full_digest: 'not-a-digest',
            },
          ],
        }),
      /full_digest/,
    );
  });

  it('round-trips through disk', async () => {
    await withTempDir(async (dir) => {
      const doc = buildLockfile({
        endpoints: buildLockfileDoc().endpoints,
        approvedBy: 'tester',
        approvedAt: '2026-12-24T12:00:00.000Z',
      });
      const path = await writeTempLockfile(dir, { bogus: true }, 'tmp.json');
      await writeLockfile(path, doc);
      const loaded = await readLockfile(path);
      assert.equal(loaded.approved_by, 'tester');
      assert.equal(loaded.endpoints[0].status, 'ok');
    });
  });

  it('readLockfile returns exit-relevant errors for missing files', async () => {
    await assert.rejects(
      () => readLockfile('/tmp/pomble-watch-does-not-exist-xyz.lock.json'),
      (err) => err instanceof LockfileError && err.code === 'READ_FAILED',
    );
  });
});

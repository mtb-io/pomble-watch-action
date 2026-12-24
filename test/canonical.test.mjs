import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  CANONICAL_VERSION,
  canonicaliseCapability,
  jcsCanonicalize,
  sha256Hex,
} from '../src/canonical.mjs';

describe('canonicaliseCapability', () => {
  it('tags digests with v1-jcs-rfc8785', () => {
    const result = canonicaliseCapability({
      tools: [{ name: 'a', description: 'x', inputSchema: {} }],
    });
    assert.equal(result.canonical_version, CANONICAL_VERSION);
    assert.equal(result.canonical_version, 'v1-jcs-rfc8785');
    assert.match(result.full_digest, /^[a-f0-9]{64}$/);
  });

  it('is stable across key-order permutations and tool reorder', () => {
    const a = canonicaliseCapability({
      tools: [
        { name: 'b', description: 'two', z: 1, a: 2 },
        { name: 'a', description: 'one', inputSchema: { type: 'object' } },
      ],
    });
    const b = canonicaliseCapability({
      tools: [
        { a: 2, z: 1, description: 'two', name: 'b' },
        { inputSchema: { type: 'object' }, description: 'one', name: 'a' },
      ],
    });
    assert.equal(a.full_digest, b.full_digest);
    assert.deepEqual(a.tool_digests, b.tool_digests);
  });

  it('strips envelope _meta but keeps schema properties named created_at', () => {
    const withMeta = canonicaliseCapability({
      tools: [
        {
          name: 't',
          description: 'd',
          _meta: { volatile: true },
          inputSchema: {
            type: 'object',
            properties: { created_at: { type: 'string' } },
          },
        },
      ],
    });
    const withoutMeta = canonicaliseCapability({
      tools: [
        {
          name: 't',
          description: 'd',
          inputSchema: {
            type: 'object',
            properties: { created_at: { type: 'string' } },
          },
        },
      ],
    });
    assert.equal(withMeta.full_digest, withoutMeta.full_digest);
    assert.ok(withMeta.canonical_json.includes('created_at'));
  });

  it('jcsCanonicalize matches sha256 of itself', () => {
    const json = jcsCanonicalize({ b: 1, a: [true, null] });
    assert.equal(json, '{"a":[true,null],"b":1}');
    assert.equal(sha256Hex(json), sha256Hex('{"a":[true,null],"b":1}'));
  });
});

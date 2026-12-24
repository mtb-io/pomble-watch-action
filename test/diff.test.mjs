import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { formatDiffReport, semanticDiff } from '../src/diff.mjs';
import { sampleTools } from './helpers.mjs';

describe('semanticDiff', () => {
  it('reports added/removed tools, schema and description changes', () => {
    const previous = {
      url: 'https://mcp.example.com/mcp',
      host: 'mcp.example.com',
      tools: sampleTools('base'),
    };
    const current = {
      url: 'https://mcp.example.com/mcp',
      host: 'mcp.example.com',
      tools: sampleTools('drift'),
    };
    const diff = semanticDiff(previous, current);
    assert.equal(diff.changed, true);
    assert.deepEqual(diff.tools_added, ['explode']);
    assert.deepEqual(diff.tools_removed, ['ping']);
    assert.ok(diff.descriptions_altered.includes('search'));
    assert.ok(diff.schemas_changed.includes('search'));
    assert.match(diff.summary, /added 1 tool/);
  });

  it('detects auth and host / redirect changes', () => {
    const previous = {
      url: 'https://old.example.com/mcp',
      host: 'old.example.com',
      oauth_metadata_digest: 'a'.repeat(64),
      tools: [],
    };
    const current = {
      url: 'https://new.example.com/mcp',
      host: 'new.example.com',
      oauth_metadata_digest: 'b'.repeat(64),
      tools: [],
    };
    const diff = semanticDiff(previous, current);
    assert.equal(diff.auth_changed, true);
    assert.equal(diff.host_changed, true);
    assert.match(formatDiffReport(current.url, diff), /auth \/ RFC 9728/);
  });

  it('reports no change for identical snapshots', () => {
    const snap = {
      url: 'https://mcp.example.com/mcp',
      host: 'mcp.example.com',
      tools: sampleTools(),
      oauth_metadata_digest: null,
    };
    const diff = semanticDiff(snap, structuredClone(snap));
    assert.equal(diff.changed, false);
    assert.equal(diff.summary, 'no semantic change');
  });
});

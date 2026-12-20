// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { digest } from 'unitflow-core'
import { createDirectHost } from '../host.mjs'
import { validateConfig } from '../index.mjs'
import { createDshStorageAdapter } from '../adapter/storage-adapter.mjs'
import { isReservedPhysicalStorageKey, readBlobsTxEpoch } from '../platform/store.mjs'
import {
  computeDurableConfigHash,
  convertWorkflowInstance,
  recoverInterruptedFilesConversions,
} from '../scripts/convert.mjs'
import { createTempWorkspace, startMockSseServer } from './helpers/mock-sse-server.mjs'

const FILE_RELEASE_TAG = 'files-compatibility-v1\n'
const sha256 = value => createHash('sha256').update(value).digest('hex')
const seal = value => {
  const body = JSON.parse(JSON.stringify(value))
  return { ...body, checksum: digest(body) }
}

function makeRelease(unitflowVersion, coreVersion = unitflowVersion, extra = {}) {
  return {
    workflowCompatibilityEpoch: 1,
    pluginVersions: {
      'dsh-unitflow': unitflowVersion,
      'unitflow-core': coreVersion,
    },
    ...extra,
  }
}

function makeSimpleProposal() {
  return {
    taskGraph: {
      title: 'Astra R16 Converter Fixture',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Paused Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'note', content: 'R16 test task spec.', parents: [] }],
      bindings: [
        {
          task: 'leaf',
          instruction: 'Write r16.txt and finish.',
          contexts: ['note'],
          inheritReports: [],
          tools: ['write', 'read'],
        },
      ],
    },
  }
}

function makeHostConfig(ws, endpoint) {
  return {
    storageFormat: 'files',
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    provider: 'mock-openai',
    model: 'mock-r16-model',
    transport: 'direct',
    systemPrompt: 'Astra R16 test worker.',
    allowedTools: ['write', 'read'],
    supervision: false,
    direct: {
      endpoint,
      api: 'openai-compatible',
      protocol: 'chat-completions',
      durable: true,
      runtime: {
        modules: ['filesystem', 'state'],
        sandboxMode: 'workspace-write',
        approvalPolicy: 'never',
        instructions: false,
      },
    },
    maxOutputTokens: 1024,
    maxRequestsPerTask: 8,
    timeoutMs: 60000,
  }
}

function retagFilesFixtureRelease({ directory, runPrefix, validatedConfig, markerRelease, checkpointRelease = markerRelease }) {
  const checkpointHash = computeDurableConfigHash(validatedConfig, null, checkpointRelease.pluginVersions)
  const markerPath = path.join(directory, '.workflow-storage-v1')
  const rawMarker = fs.readFileSync(markerPath, 'utf8')
  const parsed = JSON.parse(rawMarker.slice(FILE_RELEASE_TAG.length))
  parsed.release = markerRelease
  fs.writeFileSync(markerPath, FILE_RELEASE_TAG + JSON.stringify(parsed) + '\n', { mode: 0o600 })

  const contDir = path.join(directory, runPrefix, 'continuation')
  const head = JSON.parse(fs.readFileSync(path.join(contDir, 'head.json'), 'utf8'))
  const records = []
  let checkpointSeq = -1
  for (let seq = 1; seq <= head.sequence; seq++) {
    const rec = JSON.parse(fs.readFileSync(path.join(contDir, `record-${seq}.json`), 'utf8'))
    records.push(rec)
    if (['READY', 'PAUSED', 'REPORT_READY'].includes(rec.phase)) checkpointSeq = seq
  }
  const snapBase = path.basename(records[checkpointSeq - 1].data.snapshot.ref)
  const snapPath = path.join(contDir, snapBase)
  const snap = JSON.parse(fs.readFileSync(snapPath, 'utf8'))
  const { checksum: _s, ...snapBody } = snap
  snapBody.state.workflowCompatibilityEpoch = checkpointRelease.workflowCompatibilityEpoch
  snapBody.state.pluginVersions = { ...checkpointRelease.pluginVersions }
  snapBody.state.configHash = checkpointHash
  const newSnapBytes = Buffer.from(JSON.stringify(seal(snapBody)) + '\n', 'utf8')
  fs.writeFileSync(snapPath, newSnapBytes, { mode: 0o600 })

  let prev = checkpointSeq === 1 ? null : records[checkpointSeq - 2].checksum
  for (let seq = checkpointSeq; seq <= head.sequence; seq++) {
    const { checksum: _r, ...recBody } = records[seq - 1]
    recBody.previous = prev
    if (seq === checkpointSeq) {
      recBody.data = {
        ...recBody.data,
        snapshot: {
          ...recBody.data.snapshot,
          sha256: sha256(newSnapBytes),
          ...(Object.hasOwn(recBody.data.snapshot, 'bytes') ? { bytes: newSnapBytes.length } : {}),
        },
      }
    }
    const sealed = seal(recBody)
    prev = sealed.checksum
    fs.writeFileSync(path.join(contDir, `record-${seq}.json`), JSON.stringify(sealed) + '\n', { mode: 0o600 })
  }
  const newHead = seal({ schema: 1, sequence: head.sequence, record: prev })
  fs.writeFileSync(path.join(contDir, 'head.json'), JSON.stringify(newHead) + '\n', { mode: 0o600 })
  return {
    contDir,
    snapBase,
    snapRelKey: `${runPrefix}/continuation/${snapBase}`,
    snapPath,
    checkpointHash,
    headChecksum: newHead.record,
    headSequence: head.sequence,
  }
}

async function seedPausedFilesWorkflow(prefix) {
  const ws = createTempWorkspace(prefix)
  let calls = 0
  const server = await startMockSseServer(() => {
    calls++
    if (calls === 1) {
      return {
        id: 'resp_r16_write',
        toolCalls: [
          {
            id: 'call_r16_write',
            name: 'write',
            arguments: { file_path: 'r16.txt', content: 'R16\n' },
          },
        ],
      }
    }
    return { id: 'resp_r16_done', text: 'R16 resumed cleanly.' }
  })
  let host = null
  try {
    const config = makeHostConfig(ws, server.endpoint)
    const validated = validateConfig({ interaction: { mode: 'host' }, exposeControlTools: false, ...config })
    host = await createDirectHost(config)
    host.runner.submit(makeSimpleProposal())
    const paused = await host.runner.runNext({ expectedRevision: 1, choice: 0, pauseAfterRequests: 1 })
    assert.equal(paused.paused, true)
    await host.close()
    host = null
    return { ws, server, config, validated, paused, getCalls: () => calls }
  } catch (err) {
    if (host) await host.close()
    await server.close()
    ws.cleanup()
    throw err
  }
}

function assertNoConverterArtifacts(attemptDir, { allowUserSwapIntent = false, allowUserDirs = [] } = {}) {
  const entries = fs.readdirSync(attemptDir)
  const allowedDirSet = new Set(allowUserDirs)
  assert.equal(
    entries.some(n => n.startsWith('continuation.migrating-') && !allowedDirSet.has(n)),
    false,
    `leftover migrating dir: ${entries}`,
  )
  assert.equal(
    entries.some(n => n.startsWith('continuation.pre-convert-') && !allowedDirSet.has(n)),
    false,
    `leftover pre-convert dir: ${entries}`,
  )
  assert.equal(entries.some(n => n.startsWith('continuation.broken-')), false, `leaked continuation.broken-*: ${entries}`)
  assert.equal(entries.some(n => n.startsWith('.pending-convert-')), false, `leftover .pending-convert-*: ${entries}`)
  if (!allowUserSwapIntent) {
    assert.equal(entries.includes('continuation.swap-intent.json'), false, `leftover swap-intent: ${entries}`)
  }
}

// ============================================================================
// 1. [DSH R16 P1 #1] New converter swap intents ALWAYS use reserved
//    `.pending-convert-swap-intent.json`, and a stale legacy marker MUST NEVER
//    delete a newly written public `continuation.swap-intent.json`.
// ============================================================================

for (const crashStage of ['staged', 'intent', 'moved-live', 'swapped-pre-epoch', 'swapped']) {
  test(`DSH R16 P1 #1 (defense a — ${crashStage}): new conversions strictly write .pending-convert-swap-intent.json (never public continuation.swap-intent.json or its marker)`, async () => {
    const rel090 = makeRelease('0.9.0', '0.9.0')
    const rel100 = makeRelease('1.0.0', '1.0.0')
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow(`astra-r16-1a-${crashStage}-`)
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)

      let seenIntentPath = null
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, `backups-r16-1a-${crashStage}-crash`),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage, info) {
            if (stage === crashStage) {
              seenIntentPath = info.intentFile
              throw Object.assign(new Error(`CRASH_${crashStage}`), { code: `CRASH_${crashStage}` })
            }
          },
        }),
        err => err?.code === `CRASH_${crashStage}`,
      )

      assert.equal(path.basename(seenIntentPath), '.pending-convert-swap-intent.json')
      assert.equal(isReservedPhysicalStorageKey(`${paused.runPrefix}/.pending-convert-swap-intent.json`), true)
      const midEntries = fs.readdirSync(attemptDir)
      assert.equal(midEntries.includes('continuation.swap-intent.json'), false, 'Converter must NEVER write public continuation.swap-intent.json')
      assert.equal(
        midEntries.includes('.pending-convert-artifact.continuation.swap-intent.json.json'),
        false,
        'Converter must NEVER write a swap-intent owner marker for public continuation.swap-intent.json',
      )
      if (crashStage !== 'staged') {
        assert.equal(midEntries.includes('.pending-convert-swap-intent.json'), true)
      }

      // Even if a user writes public continuation.swap-intent.json during an even-epoch crash
      // window (staged/intent/swapped), retry recovery MUST preserve it untouched!
      const userIntentKey = `${paused.runPrefix}/continuation.swap-intent.json`
      const userBody = `{"note":"keep-during-${crashStage}"}`
      if (crashStage === 'staged' || crashStage === 'intent' || crashStage === 'swapped') {
        storage.blobs.writeBytes(userIntentKey, Buffer.from(userBody, 'utf8'))
        assert.equal(storage.blobs.readText(userIntentKey), userBody)
      }

      const retried = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, `backups-r16-1a-${crashStage}-retry`),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(retried.ok, true)
      assert.equal(retried.verification.ok, true)
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      if (crashStage === 'staged' || crashStage === 'intent' || crashStage === 'swapped') {
        assert.equal(storage.blobs.readText(userIntentKey), userBody, `Public continuation.swap-intent.json must survive ${crashStage} retry`)
        assertNoConverterArtifacts(attemptDir, { allowUserSwapIntent: true })
      } else {
        assertNoConverterArtifacts(attemptDir)
      }
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  })
}

test('DSH R16 P1 #1 (defense b & c): stale legacy swap-intent marker NEVER deletes newly written public continuation.swap-intent.json, and legacy cleanup unlinks marker BEFORE intent', async t => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A (exact Codex R16 #1 repro): stale legacy marker left after unlinking legacy intent +
  // user writes {"note":"keep"} to public continuation.swap-intent.json -> marker is cleaned, blob preserved!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r16-1b-stale-keep-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const staleMarkerPath = path.join(attemptDir, '.pending-convert-artifact.continuation.swap-intent.json.json')
      fs.writeFileSync(
        staleMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: '12345678-9ab',
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )

      const userKey = `${paused.runPrefix}/continuation.swap-intent.json`
      const userBody = '{"note":"keep"}'
      storage.blobs.writeBytes(userKey, Buffer.from(userBody, 'utf8'))
      assert.equal(storage.blobs.readText(userKey), userBody)

      // 1. --dry-run MUST NOT misclassify user blob as interruptedSwapPending and MUST NOT mutate disk
      const dry = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      })
      assert.equal(dry.ok, true)
      assert.equal(Boolean(dry.interruptedSwapPending), false)
      assert.equal(storage.blobs.readText(userKey), userBody)
      assert.equal(fs.existsSync(staleMarkerPath), true)

      // 2. Standalone recovery removes ONLY the stale marker and preserves {"note":"keep"} untouched!
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.deepEqual(rec, [])
      assert.equal(fs.existsSync(staleMarkerPath), false, 'Stale owner marker must be cleaned up')
      assert.equal(storage.blobs.exists(userKey), true, 'Newly written public continuation.swap-intent.json MUST NOT be deleted')
      assert.equal(storage.blobs.readText(userKey), userBody)

      // 3. Full conversion succeeds and still preserves {"note":"keep"}!
      const applied = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r16-1b-apply'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(applied.ok, true)
      assert.equal(storage.blobs.readText(userKey), userBody)
      assertNoConverterArtifacts(attemptDir, { allowUserSwapIntent: true })
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: stale legacy marker WITH targetDev/targetIno/targetSha256 + newly written valid-schema
  // public continuation.swap-intent.json (same opId, different inode/sha256) -> preserves replacement blob!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r16-1b-identity-mismatch-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const userKey = `${paused.runPrefix}/continuation.swap-intent.json`
      const replacementDoc = JSON.stringify({
        schema: 1,
        format: 'dsh-continuation-swap-intent-v1',
        live: 'continuation',
        staging: 'continuation.migrating-12345678-9ab',
        backup: 'continuation.pre-convert-12345678-9ab',
        expectedHeadChecksum: null,
        createdAt: '2026-02-02T00:00:00.000Z',
      })
      storage.blobs.writeBytes(userKey, Buffer.from(replacementDoc, 'utf8'))
      const liveStat = fs.lstatSync(path.join(attemptDir, 'continuation.swap-intent.json'), { bigint: true })

      const staleMarkerPath = path.join(attemptDir, '.pending-convert-artifact.continuation.swap-intent.json.json')
      fs.writeFileSync(
        staleMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: '12345678-9ab',
          targetDev: String(liveStat.dev),
          targetIno: String(liveStat.ino + 999999n),
          targetSha256: sha256('original-unlinked-intent-bytes'),
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.deepEqual(rec, [])
      assert.equal(fs.existsSync(staleMarkerPath), false, 'Mismatched stale marker must be cleaned up')
      assert.equal(storage.blobs.readText(userKey), replacementDoc, 'Replacement public blob must survive identity mismatch')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase C: stale R15 marker (no targetDev/Ino/Sha256, opId=aaaaaaaa-aaa) + newly written valid-schema
  // public continuation.swap-intent.json with different opId=bbbbbbbb-bbb -> preserves user blob!
  // Plus stale marker next to user directory continuation.swap-intent.json/note.txt -> preserves user dir!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r16-1b-opid-and-dir-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const userKey = `${paused.runPrefix}/continuation.swap-intent.json`
      const otherOpDoc = JSON.stringify({
        schema: 1,
        format: 'dsh-continuation-swap-intent-v1',
        live: 'continuation',
        staging: 'continuation.migrating-bbbbbbbb-bbb',
        backup: 'continuation.pre-convert-bbbbbbbb-bbb',
        expectedHeadChecksum: null,
        createdAt: '2026-02-02T00:00:00.000Z',
      })
      storage.blobs.writeBytes(userKey, Buffer.from(otherOpDoc, 'utf8'))
      const staleMarkerPath = path.join(attemptDir, '.pending-convert-artifact.continuation.swap-intent.json.json')
      fs.writeFileSync(
        staleMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: 'aaaaaaaa-aaa',
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )

      const dirUserKey = 'attempt_dir_stale/continuation.swap-intent.json/note.txt'
      storage.blobs.writeBytes(dirUserKey, Buffer.from('user-dir-note\n', 'utf8'))
      const dirStaleMarkerPath = path.join(ws.directory, 'attempt_dir_stale', '.pending-convert-artifact.continuation.swap-intent.json.json')
      fs.writeFileSync(
        dirStaleMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: 'attempt_dir_stale',
          dirName: 'continuation.swap-intent.json',
          opId: 'cccccccc-ccc',
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.deepEqual(rec, [])
      assert.equal(fs.existsSync(staleMarkerPath), false)
      assert.equal(fs.existsSync(dirStaleMarkerPath), false)
      assert.equal(storage.blobs.readText(userKey), otherOpDoc)
      assert.equal(storage.blobs.readText(dirUserKey), 'user-dir-note\n')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase D (control + defense c): genuine legacy continuation.swap-intent.json with matching
  // targetDev/targetIno/targetSha256 marker IS cleaned up, and the marker is unlinked STRICTLY BEFORE
  // unlinking continuation.swap-intent.json!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r16-1c-legacy-order-')
    try {
      retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const legacyIntentPath = path.join(attemptDir, 'continuation.swap-intent.json')
      const legacyMarkerPath = path.join(attemptDir, '.pending-convert-artifact.continuation.swap-intent.json.json')
      const legacyBytes = Buffer.from(JSON.stringify({
        schema: 1,
        format: 'dsh-continuation-swap-intent-v1',
        live: 'continuation',
        staging: 'continuation.migrating-12345678-9ab',
        backup: 'continuation.pre-convert-12345678-9ab',
        expectedHeadChecksum: null,
        createdAt: '2026-01-01T00:00:00.000Z',
      }, null, 2) + '\n', 'utf8')
      fs.writeFileSync(legacyIntentPath, legacyBytes, { mode: 0o600 })
      const st = fs.lstatSync(legacyIntentPath, { bigint: true })
      fs.writeFileSync(
        legacyMarkerPath,
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: '12345678-9ab',
          targetDev: String(st.dev),
          targetIno: String(st.ino),
          targetSha256: sha256(legacyBytes),
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )

      const unlinkedBasenames = []
      const origRmSync = fs.rmSync
      const spy = t.mock.method(fs, 'rmSync', function mockedRm(target, ...rest) {
        const base = path.basename(String(target))
        if (base === 'continuation.swap-intent.json' || base === '.pending-convert-artifact.continuation.swap-intent.json.json') {
          unlinkedBasenames.push(base)
        }
        return origRmSync.call(fs, target, ...rest)
      })
      try {
        const rec = recoverInterruptedFilesConversions(ws.directory)
        assert.equal(rec.length, 1)
        assert.equal(rec[0].action, 'cleaned-leftover-artifacts')
      } finally {
        spy.mock.restore()
      }

      assert.deepEqual(
        unlinkedBasenames,
        ['.pending-convert-artifact.continuation.swap-intent.json.json', 'continuation.swap-intent.json'],
        'Legacy swap-intent owner marker MUST be unlinked strictly BEFORE continuation.swap-intent.json',
      )
      assertNoConverterArtifacts(attemptDir)
    } finally {
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 2. [DSH R16 P1 #2] Recovery MUST NEVER infer converter ownership solely from
//    two public names (`continuation.swap-intent.json` + `continuation.migrating-*`).
// ============================================================================

test('DSH R16 P1 #2: two public entries (intent-shaped continuation.swap-intent.json + continuation.migrating-*/pre-convert-*) NEVER mutually authenticate or get deleted', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A (exact Codex R16 #2 repro): valid live continuation/ + ZERO reserved markers +
  // even epoch + public intent-shaped continuation.swap-intent.json + public continuation.migrating-*
  // and continuation.pre-convert-* (both inside the live paused attempt AND in a separate attempt without continuation/)!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r16-2a-two-public-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { snapPath } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)

      const forgedIntentBody = JSON.stringify({
        schema: 1,
        format: 'dsh-continuation-swap-intent-v1',
        live: 'continuation',
        staging: 'continuation.migrating-12345678-9ab',
        backup: 'continuation.pre-convert-12345678-9ab',
        expectedHeadChecksum: null,
        createdAt: '2026-01-01T00:00:00.000Z',
      })

      const publicEntries = [
        // Inside the LIVE attempt alongside valid continuation/!
        { key: `${paused.runPrefix}/continuation.swap-intent.json`, body: forgedIntentBody },
        { key: `${paused.runPrefix}/continuation.migrating-12345678-9ab/notes.txt`, body: 'keep-migrating-live\n' },
        { key: `${paused.runPrefix}/continuation.pre-convert-12345678-9ab/notes.txt`, body: 'keep-preconvert-live\n' },
        // Inside a separate attempt WITHOUT continuation/!
        { key: 'attempt_public_pair/continuation.swap-intent.json', body: forgedIntentBody },
        { key: 'attempt_public_pair/continuation.migrating-12345678-9ab/notes.txt', body: 'keep-migrating-other\n' },
        { key: 'attempt_public_pair/continuation.pre-convert-12345678-9ab/notes.txt', body: 'keep-preconvert-other\n' },
      ]
      for (const item of publicEntries) {
        const receipt = storage.blobs.writeBytes(item.key, Buffer.from(item.body, 'utf8'))
        assert.equal(receipt.kind, 'artifact')
        assert.equal(storage.blobs.readText(item.key), item.body)
      }

      // 1. Standalone recovery MUST do nothing and preserve ALL 6 public blobs untouched!
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.deepEqual(rec, [], 'Unmarked public swap-intent + migrating/pre-convert pair must NOT trigger recovery')
      for (const item of publicEntries) {
        assert.equal(storage.blobs.exists(item.key), true, `${item.key} must survive recovery`)
        assert.equal(storage.blobs.readText(item.key), item.body)
      }

      // 2. --dry-run MUST NOT misclassify the public pair as interruptedSwapPending
      const dry = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      })
      assert.equal(dry.ok, true)
      assert.equal(Boolean(dry.interruptedSwapPending), false)
      for (const item of publicEntries) {
        assert.equal(storage.blobs.readText(item.key), item.body)
      }

      // 3. Full conversion MUST migrate live continuation/ to 1.0.0 AND preserve ALL 6 public blobs untouched!
      const applied = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        backupDir: path.join(ws.base, 'backups-r16-2a-apply'),
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: false,
      })
      assert.equal(applied.ok, true)
      assert.equal(applied.verification.ok, true)
      assert.deepEqual(applied.interruptedRecovery ?? [], [])
      assert.deepEqual(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.pluginVersions, rel100.pluginVersions)
      for (const item of publicEntries) {
        assert.equal(storage.blobs.exists(item.key), true, `${item.key} must survive full conversion`)
        assert.equal(storage.blobs.readText(item.key), item.body)
      }
      assertNoConverterArtifacts(attemptDir, {
        allowUserSwapIntent: true,
        allowUserDirs: ['continuation.migrating-12345678-9ab', 'continuation.pre-convert-12345678-9ab'],
      })
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B (cross-contamination attack): real staged crash creates converter-owned
  // continuation.migrating-<realOpId> + marker; public caller then writes a forged
  // continuation.swap-intent.json naming BOTH the real staging dir AND a user's unmarked
  // continuation.pre-convert-deadbeef-123/secret.txt -> recovery MUST NOT delete the user's
  // continuation.swap-intent.json OR continuation.pre-convert-deadbeef-123/secret.txt!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r16-2b-cross-taint-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)

      const userBackupKey = `${paused.runPrefix}/continuation.pre-convert-deadbeef-123/secret.txt`
      storage.blobs.writeBytes(userBackupKey, Buffer.from('user-secret\n', 'utf8'))

      let realStagingName = null
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r16-2b-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage, info) {
            if (stage === 'staged') {
              realStagingName = path.basename(info.stagingDir)
              throw Object.assign(new Error('CRASH_STAGED'), { code: 'CRASH_STAGED' })
            }
          },
        }),
        err => err?.code === 'CRASH_STAGED',
      )
      assert.ok(realStagingName && realStagingName.startsWith('continuation.migrating-'))

      const forgedKey = `${paused.runPrefix}/continuation.swap-intent.json`
      const forgedBody = JSON.stringify({
        schema: 1,
        format: 'dsh-continuation-swap-intent-v1',
        live: 'continuation',
        staging: realStagingName,
        backup: 'continuation.pre-convert-deadbeef-123',
        expectedHeadChecksum: null,
        createdAt: '2026-01-01T00:00:00.000Z',
      })
      storage.blobs.writeBytes(forgedKey, Buffer.from(forgedBody, 'utf8'))

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'cleaned-leftover-artifacts')

      // Converter's own staging dir & marker are gone, while BOTH user entries survive untouched!
      assert.equal(fs.existsSync(path.join(attemptDir, realStagingName)), false)
      assert.equal(storage.blobs.readText(forgedKey), forgedBody, 'Unmarked public continuation.swap-intent.json must survive')
      assert.equal(storage.blobs.readText(userBackupKey), 'user-secret\n', 'Unmarked user continuation.pre-convert-* must NOT be tainted/deleted')
      assertNoConverterArtifacts(attemptDir, {
        allowUserSwapIntent: true,
        allowUserDirs: ['continuation.pre-convert-deadbeef-123'],
      })
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

// ============================================================================
// 3. [DSH R16 P1 #3] Even-epoch `swapped` rollback MUST fence BOTH renames
//    (`live -> .pending-convert-broken-*` AND `pre-convert -> live`) under a
//    converter-owned ODD `.blobs-tx.epoch`.
// ============================================================================

test('DSH R16 P1 #3: even-epoch swapped rollback opens converter-owned ODD epoch BEFORE moved-corrupt-live, fencing public readers/writers across the missing-live gap and recovering cleanly to EVEN', async () => {
  const rel090 = makeRelease('0.9.0', '0.9.0')
  const rel100 = makeRelease('1.0.0', '1.0.0')

  // Subcase A (exact Codex R16 #3 repro): swapped at EVEN epoch -> corrupt live head ->
  // interrupt recovery at moved-corrupt-live -> epoch is ODD (even+1, convert-rollback-*),
  // public read(report.txt) & write(new.txt) BOTH fail closed, dryRun inspects cleanly, and
  // re-running recovery completes pre-convert -> live, advances epoch to EVEN (even+2), and restores report.txt!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r16-3a-even-rollback-fence-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('complete\n', 'utf8'))
      const baselineList = storage.blobs.list()
      const baselineUsage = storage.blobs.usageBytes()

      // 1. Crash conversion at 'swapped' (clean EVEN epoch)
      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r16-3a-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      const evenEpochBeforeRollback = readBlobsTxEpoch(ws.directory)
      assert.equal(evenEpochBeforeRollback.seq % 2, 0, 'Epoch at swapped must be EVEN')

      // 2. Corrupt live head.json (no post-swap divergence)
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      // 3. Interrupt rollback at moved-corrupt-live (live moved -> .pending-convert-broken-*, backup NOT yet moved -> live)
      let capturedBrokenName = null
      let capturedIntentFile = null
      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory, {
          _onRecoveryStep(stage, info) {
            if (stage === 'moved-corrupt-live') {
              capturedBrokenName = info.brokenName
              capturedIntentFile = info.intentFile
              throw Object.assign(new Error('CRASH_MOVED_CORRUPT_LIVE'), { code: 'CRASH_MOVED_CORRUPT_LIVE' })
            }
          },
        }),
        err => err?.code === 'CRASH_MOVED_CORRUPT_LIVE',
      )

      // 4. Verify rollback-owned ODD epoch + reserved swap-intent metadata during missing-live gap!
      assert.equal(fs.existsSync(contDir), false, 'live continuation/ is temporarily absent at moved-corrupt-live')
      assert.ok(capturedBrokenName && capturedBrokenName.startsWith('.pending-convert-broken-'))
      assert.equal(path.basename(capturedIntentFile), '.pending-convert-swap-intent.json')

      const oddEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(oddEpoch.exists, true)
      assert.equal(oddEpoch.seq, evenEpochBeforeRollback.seq + 1, 'Rollback must advance EVEN epoch -> ODD (seq+1) before moved-corrupt-live')
      assert.equal(oddEpoch.seq % 2, 1)
      assert.equal(oddEpoch.state, null)
      assert.ok(oddEpoch.txId.startsWith('convert-rollback-'), `Expected convert-rollback-* txId, got ${oddEpoch.txId}`)

      const intentDoc = JSON.parse(fs.readFileSync(capturedIntentFile, 'utf8'))
      assert.equal(intentDoc.swapEpochTxId, oddEpoch.txId)
      assert.equal(intentDoc.swapEpochOddSeq, oddEpoch.seq)
      assert.ok(intentDoc.liveSnapshot && Array.isArray(intentDoc.liveSnapshot.entries))

      // 5. Public readers AND public writers MUST be fenced (cannot see missing report.txt or write new.txt into the gap!)
      assert.throws(
        () => storage.blobs.readText(reportKey),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
        'Public reader must be fenced instead of observing missing report.txt',
      )
      assert.throws(
        () => storage.blobs.exists(reportKey),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      )
      assert.throws(
        () => storage.blobs.list(),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      )
      assert.throws(
        () => storage.blobs.usageBytes(),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      )
      const gapWriteKey = `${paused.runPrefix}/continuation/new.txt`
      assert.throws(
        () => storage.blobs.writeBytes(gapWriteKey, Buffer.from('must-be-fenced\n', 'utf8')),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
        'Public writer must be fenced instead of writing new.txt into missing-live gap',
      )
      assert.equal(fs.existsSync(contDir), false, 'Blocked public write must NOT recreate continuation/')

      // 6. --dry-run MUST inspect the rollback-owned odd epoch cleanly read-only without mutating disk or epoch!
      const midEntriesSorted = fs.readdirSync(attemptDir).sort()
      const dry = convertWorkflowInstance(ws.directory, {
        projectRoot: ws.projectRoot,
        storageRoot: ws.storageRoot,
        executionConfig: validated,
        targetRelease: rel100,
        dryRun: true,
      })
      assert.equal(dry.ok, true)
      assert.equal(dry.interruptedSwapPending, true)
      assert.deepEqual(fs.readdirSync(attemptDir).sort(), midEntriesSorted)
      assert.equal(readBlobsTxEpoch(ws.directory).seq, oddEpoch.seq)

      // 7. Re-running recovery recognizes rollback-owned odd epoch, completes pre-convert -> live,
      //    advances epoch to EVEN (odd+1), cleans up .pending-convert-broken-* + markers + swap-intent!
      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'restored-from-pre-convert')

      const finalEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(finalEpoch.seq, oddEpoch.seq + 1, 'Recovery must advance rollback ODD epoch -> clean EVEN (seq+2)')
      assert.equal(finalEpoch.seq % 2, 0)
      assert.equal(finalEpoch.state, null)
      assertNoConverterArtifacts(attemptDir)

      // 8. report.txt is restored cleanly, baseline usage/list match, and public writes succeed again!
      assert.equal(storage.blobs.readText(reportKey), 'complete\n')
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
      assert.deepEqual(storage.blobs.list(), baselineList)
      assert.equal(storage.blobs.usageBytes(), baselineUsage)

      storage.blobs.writeBytes(gapWriteKey, Buffer.from('after-recovery-ok\n', 'utf8'))
      assert.equal(storage.blobs.readText(gapWriteKey), 'after-recovery-ok\n')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase B: interrupt even-epoch rollback at BOTH `opened-rollback-epoch` (before moved-corrupt-live)
  // AND `restored-backup-pre-epoch` (after backup -> live, before advancing epoch) -> retry finishes cleanly!
  for (const interruptStage of ['opened-rollback-epoch', 'restored-backup-pre-epoch']) {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow(`astra-r16-3b-${interruptStage}-`)
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('complete\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, `backups-r16-3b-${interruptStage}-crash`),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )
      const evenSeq = readBlobsTxEpoch(ws.directory).seq
      assert.equal(evenSeq % 2, 0)
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory, {
          _onRecoveryStep(stage) {
            if (stage === interruptStage) {
              throw Object.assign(new Error(`CRASH_${interruptStage}`), { code: `CRASH_${interruptStage}` })
            }
          },
        }),
        err => err?.code === `CRASH_${interruptStage}`,
      )

      const oddEpoch = readBlobsTxEpoch(ws.directory)
      assert.equal(oddEpoch.seq, evenSeq + 1)
      assert.ok(oddEpoch.txId.startsWith('convert-rollback-'))
      assert.throws(
        () => storage.blobs.readText(reportKey),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      )

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(readBlobsTxEpoch(ws.directory).seq, oddEpoch.seq + 1)
      assertNoConverterArtifacts(attemptDir)
      assert.equal(storage.blobs.readText(reportKey), 'complete\n')
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase C: if restored live fails liveSnapshot verification right before advancing the rollback
  // odd epoch, recovery MUST refuse to advance the odd epoch and fail closed with WORKFLOW_CONVERSION_ARTIFACT_DAMAGED!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r16-3c-verify-pre-epoch-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('complete\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r16-3c-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )
      const evenSeq = readBlobsTxEpoch(ws.directory).seq
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory, {
          _onRecoveryStep(stage) {
            if (stage === 'restored-backup-pre-epoch') {
              fs.writeFileSync(path.join(contDir, 'report.txt'), 'corrupted-before-epoch\n', { mode: 0o600 })
            }
          },
        }),
        err => err?.code === 'WORKFLOW_CONVERSION_ARTIFACT_DAMAGED',
      )
      assert.equal(readBlobsTxEpoch(ws.directory).seq, evenSeq + 1, 'Odd epoch MUST stay odd if restored live fails liveSnapshot verification')
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }

  // Subcase D: even-epoch rollback starting from a LEGACY public continuation.swap-intent.json + marker
  // migrates the rollback intent to reserved .pending-convert-swap-intent.json, cleans the legacy marker/file,
  // fences moved-corrupt-live under odd epoch, and recovers cleanly to EVEN!
  {
    const { ws, server, validated, paused } = await seedPausedFilesWorkflow('astra-r16-3d-legacy-even-rollback-')
    const storage = createDshStorageAdapter({
      storageFormat: 'files',
      projectRoot: ws.projectRoot,
      storageRoot: ws.storageRoot,
      directory: ws.directory,
    })
    try {
      const { contDir, snapPath, checkpointHash } = retagFilesFixtureRelease({
        directory: ws.directory,
        runPrefix: paused.runPrefix,
        validatedConfig: validated,
        markerRelease: rel090,
      })
      const attemptDir = path.join(ws.directory, paused.runPrefix)
      const reportKey = `${paused.runPrefix}/continuation/report.txt`
      storage.blobs.writeBytes(reportKey, Buffer.from('complete-legacy\n', 'utf8'))

      assert.throws(
        () => convertWorkflowInstance(ws.directory, {
          projectRoot: ws.projectRoot,
          storageRoot: ws.storageRoot,
          backupDir: path.join(ws.base, 'backups-r16-3d-crash'),
          executionConfig: validated,
          targetRelease: rel100,
          dryRun: false,
          _onFilesWriteStep(stage) {
            if (stage === 'swapped') throw Object.assign(new Error('CRASH_SWAPPED'), { code: 'CRASH_SWAPPED' })
          },
        }),
        err => err?.code === 'CRASH_SWAPPED',
      )

      // Move reserved intent to legacy public continuation.swap-intent.json + matching owner marker
      const reservedIntentPath = path.join(attemptDir, '.pending-convert-swap-intent.json')
      const legacyIntentPath = path.join(attemptDir, 'continuation.swap-intent.json')
      const rawIntent = fs.readFileSync(reservedIntentPath)
      const intentDoc = JSON.parse(rawIntent.toString('utf8'))
      fs.writeFileSync(legacyIntentPath, rawIntent, { mode: 0o600 })
      fs.rmSync(reservedIntentPath, { force: true })
      const legacyStat = fs.lstatSync(legacyIntentPath, { bigint: true })
      const backupOpId = intentDoc.backup.slice('continuation.pre-convert-'.length)
      fs.writeFileSync(
        path.join(attemptDir, '.pending-convert-artifact.continuation.swap-intent.json.json'),
        JSON.stringify({
          format: 'dsh-conversion-artifact-v1',
          kind: 'swap-intent',
          attempt: paused.runPrefix,
          dirName: 'continuation.swap-intent.json',
          opId: backupOpId,
          targetDev: String(legacyStat.dev),
          targetIno: String(legacyStat.ino),
          targetSha256: sha256(rawIntent),
          createdAt: '2026-01-01T00:00:00.000Z',
        }, null, 2) + '\n',
        { mode: 0o600 },
      )

      const evenSeq = readBlobsTxEpoch(ws.directory).seq
      fs.writeFileSync(path.join(contDir, 'head.json'), '{truncated-json', { mode: 0o600 })

      assert.throws(
        () => recoverInterruptedFilesConversions(ws.directory, {
          _onRecoveryStep(stage) {
            if (stage === 'moved-corrupt-live') {
              throw Object.assign(new Error('CRASH_MOVED_CORRUPT_LIVE'), { code: 'CRASH_MOVED_CORRUPT_LIVE' })
            }
          },
        }),
        err => err?.code === 'CRASH_MOVED_CORRUPT_LIVE',
      )

      // Legacy public intent & its marker are already gone; reserved .pending-convert-swap-intent.json + odd epoch fence the gap!
      const midEntries = fs.readdirSync(attemptDir)
      assert.equal(midEntries.includes('.pending-convert-swap-intent.json'), true)
      assert.equal(midEntries.includes('continuation.swap-intent.json'), false)
      assert.equal(midEntries.includes('.pending-convert-artifact.continuation.swap-intent.json.json'), false)
      assert.equal(readBlobsTxEpoch(ws.directory).seq, evenSeq + 1)
      assert.throws(
        () => storage.blobs.writeBytes(`${paused.runPrefix}/continuation/new.txt`, Buffer.from('blocked\n', 'utf8')),
        err => err?.code === 'WORKFLOW_STORAGE_INCOMPLETE_TRANSACTION',
      )

      const rec = recoverInterruptedFilesConversions(ws.directory)
      assert.equal(rec.length, 1)
      assert.equal(rec[0].action, 'restored-from-pre-convert')
      assert.equal(readBlobsTxEpoch(ws.directory).seq, evenSeq + 2)
      assertNoConverterArtifacts(attemptDir)
      assert.equal(storage.blobs.readText(reportKey), 'complete-legacy\n')
      assert.equal(JSON.parse(fs.readFileSync(snapPath, 'utf8')).state.configHash, checkpointHash)
    } finally {
      await storage.close()
      await server.close()
      ws.cleanup()
    }
  }
})

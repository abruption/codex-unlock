// Linux-only real-kernel checks for the G2 models (#126 research). On other
// platforms every test is skipped and proves nothing.
//
// Same-user synthetic Python holders in a fresh private scratch directory
// (RESEARCH_TMP_ROOT, or /tmp on Linux). No holder is signalled: holders end
// on stdin EOF, a runner-owned release file, or their own lifetime, and every
// wait is bounded. A bound that expires fails the test as incomplete; it is
// never escalated. Probers close their FD and stop on EOF as well. These tests measure
// /proc/locks and fdinfo semantics only; they do not run the product or any
// Codex process.
import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import fs from 'node:fs'
import path from 'node:path'
import { performance } from 'node:perf_hooks'
import process from 'node:process'
import { setTimeout as delay } from 'node:timers/promises'
import { test } from 'node:test'
import { freshPrivateDir, startChild, stopAll } from '../../126-guard-liveness/lib/common.mjs'
import { decideG4, parseProcLocks } from './designs.mjs'

const linux = process.platform === 'linux'
const skip = linux ? false : 'Linux-only real /proc test; skipped on this platform'
const HOLD = `
import fcntl, json, os, select, sys, time
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
duplicate = os.dup(fd)
opener = os.open(sys.argv[1], os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
try:
    fcntl.flock(opener, fcntl.LOCK_EX | fcntl.LOCK_NB)
    raise RuntimeError("independent description did not contend")
except BlockingIOError:
    pass
with open("/proc/self/stat") as stat:
    text = stat.read()
print(json.dumps({"pid": os.getpid(), "ticks": text[text.rindex(") ") + 2:].split()[19],
                  "fd": fd, "duplicate": duplicate, "opener": opener}), flush=True)
deadline = time.monotonic() + 20
while time.monotonic() < deadline:
    r, _, _ = select.select([0], [], [], max(0, deadline - time.monotonic()))
    if r and not os.read(0, 4096):
        break
`
// Grandchild: holds the inherited description FD. Its control channel is the
// runner-owned directory CTL, independent of any pipe: it writes ready.json
// (exclusive), holds until CTL/release exists or its own 20 s lifetime ends,
// closes the FD, writes exit.json and exits (0 on release, 3 on lifetime).
const GRANDCHILD = `
import json, os, sys, time
fd = int(sys.argv[1]); ctl = sys.argv[2]
deadline = time.monotonic() + 20
def ticks():
    try:
        text = open("/proc/self/stat").read()
        return text[text.rindex(") ") + 2:].split()[19]
    except OSError:
        return None
def record(name, value):
    out = os.open(os.path.join(ctl, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(out, json.dumps(value).encode()); os.close(out)
record("ready.json", {"pid": os.getpid(), "ticks": ticks(), "fd": fd})
released = False
while time.monotonic() < deadline:
    if os.path.exists(os.path.join(ctl, "release")):
        released = True
        break
    time.sleep(0.02)
os.close(fd)
record("exit.json", {"pid": os.getpid(), "ticks": ticks(), "released": released})
sys.exit(0 if released else 3)
`
// Parent: takes the flock, starts the grandchild with the description and
// no inherited stdio, prints both PIDs and exits without closing the lock
// (the grandchild's copy keeps the description).
const PARENT = `
import fcntl, json, os, subprocess, sys
fd = os.open(sys.argv[1], os.O_RDWR | os.O_NOFOLLOW)
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
child = subprocess.Popen([sys.executable, "-I", "-c", ${JSON.stringify(GRANDCHILD)}, str(fd), sys.argv[2]], pass_fds=(fd,),
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(json.dumps({"parent": os.getpid(), "child": child.pid, "fd": fd}), flush=True)
os._exit(0)
`
const PROBE = `
import fcntl, json, os, select, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
try:
    info = os.fstat(fd)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    status = "free"
except BlockingIOError:
    status = "held"
finally:
    os.close(fd)
print(json.dumps({"status": status, "dev": str(info.st_dev), "inode": str(info.st_ino)}), flush=True)
if not select.select([0], [], [], 10)[0] or os.read(0, 1):
    sys.exit(3)
`

const devParts = (dev) => ({ major: ((dev >> 8n) & 0xfffn) | ((dev >> 32n) & 0xfffff000n), minor: (dev & 0xffn) | ((dev >> 12n) & 0xffffff00n) })
const targetOf = (file) => { const s = fs.statSync(file, { bigint: true }); return { ...devParts(s.dev), inode: s.ino } }
// This reader is limited to the lab's regular descriptors. It bounds bytes,
// not the time spent inside a procfs syscall.
function readBounded(file, limit) {
  const fd = fs.openSync(file, 'r')
  try {
    const buf = Buffer.alloc(limit + 1)
    let read = 0
    while (read <= limit) {
      const n = fs.readSync(fd, buf, read, buf.length - read, null)
      if (n === 0) return buf.toString('utf8', 0, read)
      read += n
    }
    throw new Error(`procfs_byte_limit: incomplete observation above ${limit} bytes`)
  } finally { fs.closeSync(fd) }
}

function descriptorLocks(text, target) {
  if (!text.endsWith('\n')) throw new Error('fdinfo_truncated')
  const rows = []
  for (const line of text.split('\n')) {
    if (!/^\s*lock/i.test(line)) continue
    const match = /^lock:\s+(.+)$/.exec(line)
    if (!match) throw new Error('fdinfo_malformed')
    const parsed = parseProcLocks(`${match[1]}\n`, target)
    if (parsed.length !== 1) throw new Error('fdinfo_target_mismatch')
    rows.push(parsed[0])
  }
  return rows
}

function sampleFd(pid, fd, file, target) {
  const entry = `/proc/${pid}/fd/${fd}`
  const check = () => {
    assert.equal(fs.readlinkSync(entry), file)
    assert.deepEqual(targetOf(entry), target)
  }
  check()
  const text = readBounded(`/proc/${pid}/fdinfo/${fd}`, 65536)
  const inodes = text.split('\n').filter((line) => line.startsWith('ino:')).map((line) => line.slice(4).trim())
  assert.deepEqual(inodes, [String(target.inode)])
  const rows = descriptorLocks(text, target)
  check()
  return rows
}

async function withCleanup(check, cleanup) {
  let result
  let failure
  try { result = await check() } catch (error) { failure = error }
  try { await cleanup() } catch (error) {
    if (failure) throw new AggregateError([failure, error], 'measurement and cleanup failed', { cause: error })
    throw error
  }
  if (failure) throw failure
  return result
}

async function probe(file, target) {
  const live = new Set()
  return await withCleanup(async () => {
    assert.deepEqual(targetOf(file), target)
    const child = startChild('python3', ['-I', '-c', PROBE, file], { env: { PATH: '/usr/bin:/bin' } }, live)
    const { status, dev, inode } = JSON.parse(await child.ready)
    assert.match(dev, /^\d+$/)
    assert.match(inode, /^\d+$/)
    assert.deepEqual({ ...devParts(BigInt(dev)), inode: BigInt(inode) }, target)
    assert.deepEqual(targetOf(file), target)
    return status
  }, async () => {
    for (const r of await stopAll(live, 5000)) {
      assert.equal(r.incomplete, undefined, 'probe exit incomplete (not signalled)')
      assert.deepEqual([r.exitCode, r.signal, r.stdinErrors.length], [0, null, 0])
    }
  })
}

// Read/parse errors are not evidence that the instance exited.
function instance(pid, read = fs.readFileSync) {
  try {
    const text = read(`/proc/${pid}/stat`, 'utf8')
    const end = text.lastIndexOf(') ')
    if (end < 0 || !text.startsWith(`${pid} (`) || !text.endsWith('\n')) return { state: 'unknown' }
    const fields = text.slice(end + 2).trim().split(/\s+/)
    if (!/^[RSDTtZXIPW]$/.test(fields[0]) || !/^\d+$/.test(fields[19])) return { state: 'unknown' }
    return { state: /^[ZX]$/.test(fields[0]) ? 'ended' : 'live', ticks: fields[19] }
  } catch (error) { return { state: error.code === 'ENOENT' ? 'ended' : 'unknown' } }
}
const liveTicks = (pid) => {
  const observed = instance(pid)
  return observed.state === 'live' ? observed.ticks : null
}
const ended = (observed, ticks) => observed.state === 'ended' ||
  (observed.state === 'live' && observed.ticks !== ticks)
const within = (promise, ms) => Promise.race([promise, delay(ms, 'incomplete', { ref: false })])
async function waitFor(check, ms) {
  const until = performance.now() + ms
  while (performance.now() < until) { const v = check(); if (v) return v; await delay(20) }
  return null
}
const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')) } catch { return null } }
function scratch() {
  const dir = freshPrivateDir('126-g2-locks')
  const file = path.join(dir, 'thread.lock')
  fs.writeFileSync(file, '', { flag: 'wx', mode: 0o600 })
  const ctl = path.join(dir, 'ctl')
  fs.mkdirSync(ctl, { mode: 0o700 })
  return { file, ctl }
}

test('unreadable or malformed instance evidence never confirms exit', () => {
  const read = (code) => () => { throw Object.assign(new Error('fixture'), { code }) }
  assert.equal(ended(instance(42, read('EACCES')), '7'), false)
  assert.equal(ended(instance(42, read('ENOENT')), '7'), true)
  assert.equal(ended(instance(42, () => '42 (bad) Z'), '7'), false)
  assert.equal(ended(instance(42, () => `42 (bad) R ${'0 '.repeat(18)}8`), '7'), false)
  const observed = (state) => instance(42, () => `42 (test) ${state} ${'0 '.repeat(18)}7\n`)
  assert.equal(ended(observed('R'), '7'), false)
  assert.equal(ended(observed('R'), '8'), true)
  assert.equal(ended(observed('Z'), '7'), true)
})

test('the fixture parser distinguishes malformed, blocked, different and duplicate lock evidence', () => {
  const target = { major: 8n, minor: 1n, inode: 789n }
  const write = 'lock:\t1: FLOCK  ADVISORY  WRITE 42 08:01:789 0 EOF\n'
  const grant = { blocked: false, access: 'WRITE', pid: 42 }
  assert.deepEqual(descriptorLocks(write + write, target), [grant, grant])
  assert.deepEqual(descriptorLocks(write.replace('FLOCK', '-> FLOCK'), target), [{ ...grant, blocked: true }])
  assert.deepEqual(descriptorLocks(write.replace('WRITE', 'READ'), target), [{ ...grant, access: 'READ' }])
  for (const line of [write.slice(0, -1), 'lock: malformed\n', ` ${write}`, `${write}\t${write}`, write.replace('FLOCK', 'POSIX'),
    write.replace('FLOCK', 'OFDLCK'), write.replace('0 EOF', '1 EOF'), write.replace('789', '790'),
    write.replace('08:01', '08:02')]) {
    assert.throws(() => descriptorLocks(line, target), /^(?:Error: )?(?:proc_locks|fdinfo)_/)
  }
})

test('direct holder: a duplicate shares the flock, an independent open in the same process does not', { skip }, async () => {
  const { file } = scratch()
  const live = new Set()
  const target = targetOf(file)
  await withCleanup(async () => {
    const holder = startChild('python3', ['-I', '-c', HOLD, file], { env: { PATH: '/usr/bin:/bin' } }, live)
    const ready = JSON.parse(await holder.ready)
    assert.equal(ready.pid, holder.pid)
    assert.match(ready.ticks, /^\d+$/)
    const fds = [ready.fd, ready.duplicate, ready.opener]
    assert.ok(fds.every((fd) => Number.isSafeInteger(fd) && fd >= 0))
    assert.equal(new Set(fds).size, 3)
    assert.equal(liveTicks(ready.pid), ready.ticks)
    const expected = [{ blocked: false, access: 'WRITE', pid: ready.pid }]
    assert.deepEqual(parseProcLocks(readBounded('/proc/locks', 1048576), target), expected)
    assert.deepEqual(sampleFd(ready.pid, ready.fd, file, target), expected)
    assert.deepEqual(sampleFd(ready.pid, ready.duplicate, file, target), expected)
    assert.deepEqual(sampleFd(ready.pid, ready.opener, file, target), [])
    assert.equal(await probe(file, target), 'held')
    assert.deepEqual(targetOf(file), target)
    assert.equal(liveTicks(ready.pid), ready.ticks)
  }, async () => {
    for (const r of await stopAll(live, 5000)) {
      assert.equal(r.incomplete, undefined, 'holder exit incomplete (not signalled)')
      assert.deepEqual([r.exitCode, r.signal, r.stdinErrors.length], [0, null, 0])
    }
  })
  assert.equal(await probe(file, target), 'free')
  fs.rmSync(path.dirname(file), { recursive: true })
})

test('inherited description: the grandchild keeps the lock, /proc/locks keeps the acquirer, G4 refuses the grandchild', { skip }, async () => {
  const { file, ctl } = scratch()
  const live = new Set()
  const target = targetOf(file)
  let grand = null
  let expectedChild
  await withCleanup(async () => {
    const parent = startChild('python3', ['-I', '-c', PARENT, file, ctl], { env: { PATH: '/usr/bin:/bin' } }, live)
    const ids = JSON.parse(await parent.ready)
    expectedChild = ids.child
    const parentExit = await within(parent.exited, 5000)
    assert.notEqual(parentExit, 'incomplete', 'parent exit unconfirmed within 5 s')
    assert.deepEqual(parentExit, { exitCode: 0, signal: null })
    grand = await waitFor(() => readJson(path.join(ctl, 'ready.json')), 5000)
    assert.ok(grand, 'grandchild ready record missing within 5 s')
    assert.equal(grand.pid, ids.child)
    assert.match(grand.ticks, /^\d+$/)
    // Instance binding before and after every measurement.
    assert.equal(liveTicks(grand.pid), grand.ticks, 'grandchild instance not live at measurement start')
    assert.equal(await probe(file, target), 'held')
    const procLocks = readBounded('/proc/locks', 65536)
    const granted = parseProcLocks(procLocks, target).filter((r) => !r.blocked)
    // Init PID namespace: the exited acquirer's PID. Child namespace: omitted.
    assert.ok(granted.length === 0 || (granted.length === 1 && granted[0].pid === ids.parent), JSON.stringify(granted))
    const locks = sampleFd(grand.pid, grand.fd, file, target)
    assert.equal(locks.length, 1)
    assert.equal(locks[0].blocked, false)
    assert.equal(locks[0].access, 'WRITE')
    // sampleFd checked the exact target of every parsed row. The model
    // reuses this observation and does not bind the historical acquirer.
    const rows = locks.map(() => ({ ...target }))
    const link = fs.readlinkSync(`/proc/${grand.pid}/fd/${grand.fd}`)
    const descriptors = fs.readdirSync(`/proc/${grand.pid}/fd`).sort((a, b) => Number(a) - Number(b))
    const s = { descriptors, readlink: link, startTicks: grand.ticks }
    const decision = decideG4({ candidatePid: grand.pid, candidateFd: String(grand.fd), candidates: [String(grand.fd)], target,
      pre: { ...s, fdinfoRows: rows }, guard: { ...s, probe: 'held', pidNamespaceSame: true, mountNamespaceSame: true, procLocks },
      post: { ...s, fdinfoRows: rows, commandUnchanged: true } })
    assert.equal(decision.decision, 'refuse')
    assert.equal(decision.reason, granted.length ? 'acquirer_pid_mismatch' : 'proc_locks_no_granted_row')
    assert.equal(liveTicks(grand.pid), grand.ticks, 'grandchild instance changed during measurement')
  }, async () => {
    // Runner-owned release; never a signal.
    const failures = []
    try {
      fs.writeFileSync(path.join(ctl, 'release'), '', { flag: 'wx', mode: 0o600 })
    } catch (error) {
      failures.push(new Error('release failed, grandchild exit unconfirmed (incomplete)', { cause: error }))
    }
    try {
      for (const r of await stopAll(live, 5000)) {
        assert.equal(r.incomplete, undefined, 'parent exit incomplete')
        assert.deepEqual([r.exitCode, r.signal, r.stdinErrors.length], [0, null, 0])
      }
    } catch (error) { failures.push(error) }
    try {
      if (!grand && expectedChild) grand = await waitFor(() => readJson(path.join(ctl, 'ready.json')), 1000)
      assert.ok(grand && Number.isSafeInteger(grand.pid) && grand.pid > 0 &&
        grand.pid === expectedChild, 'grandchild identity unconfirmed (incomplete)')
      assert.match(grand.ticks, /^\d+$/)
      const exit = await waitFor(() => readJson(path.join(ctl, 'exit.json')), 5000)
      assert.ok(exit, 'grandchild exit record missing within 5 s (incomplete, not signalled)')
      assert.deepEqual([exit.pid, exit.ticks, exit.released], [grand.pid, grand.ticks, true])
      const confirmed = await waitFor(() => ended(instance(grand.pid), grand.ticks), 5000)
      assert.ok(confirmed, 'grandchild exit unconfirmed within 5 s (incomplete)')
      assert.equal(await probe(file, target), 'free')
    } catch (error) { failures.push(error) }
    if (failures.length) throw new AggregateError(failures, 'inherited fixture cleanup incomplete')
  })
  fs.rmSync(path.dirname(file), { recursive: true })
})

test('epoll fdinfo reaches the file type show_fdinfo callback (tfd lines)', { skip }, (t) => {
  const epoll = fs.readdirSync('/proc/self/fd').find((n) => { try { return fs.readlinkSync(`/proc/self/fd/${n}`) === 'anon_inode:[eventpoll]' } catch { return false } })
  if (!epoll) { t.skip('no epoll descriptor in this process'); return }
  const text = fs.readFileSync(`/proc/self/fdinfo/${epoll}`, 'utf8')
  // ep_show_fdinfo prints one tfd line per watched descriptor while holding ep->mtx.
  assert.match(text, /^tfd:\s+\d+/m)
})

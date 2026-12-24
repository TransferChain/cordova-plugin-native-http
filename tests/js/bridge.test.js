import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { it as test } from 'mocha'
import vm from 'node:vm'

function bridge(exec) {
  const module = { exports: {} }

  vm.runInNewContext(
    readFileSync(new URL('../../www/UltraHTTP.js', import.meta.url), 'utf8'),
    {
      module,
      require(id) {
        assert.equal(id, 'cordova/exec')
        return exec
      }
    }
  )
  return module.exports
}

test('request hands options, binary body and callbacks to native unchanged', () => {
  const calls = [],
    plugin = bridge((...args) => calls.push(args)),
    options = { id: 'synthetic', url: 'https://example.invalid/', pins: [] },
    body = new Uint8Array([0, 127, 128, 255]).buffer,
    success = () => {},
    failure = () => {}

  assert.equal(plugin.request(options, body, success, failure), undefined)
  assert.equal(calls.length, 1)

  const [onSuccess, onFailure, service, action, args] = calls[0]

  assert.equal(onSuccess, success)
  assert.equal(onFailure, failure)
  assert.equal(service, 'UltraHTTP')
  assert.equal(action, 'request')
  assert.equal(args.length, 2)
  assert.equal(args[0], options)
  assert.equal(args[1], body)
})

test('a native failure reaches the caller once, without a retry', () => {
  const failures = []

  let calls = 0

  const plugin = bridge((_success, failure) => {
    calls++
    failure({ code: 'TLS_ERROR' })
  })

  plugin.request(
    {},
    null,
    () => assert.fail('Unexpected success'),
    (error) => failures.push(error)
  )
  assert.equal(calls, 1)
  assert.deepEqual(failures, [{ code: 'TLS_ERROR' }])
})

test('cancel sends only the request id and ignores both native outcomes', () => {
  const calls = [],
    plugin = bridge((...args) => calls.push(args))

  plugin.cancel('synthetic')

  const [onSuccess, onFailure, service, action, args] = calls[0]

  assert.equal(calls.length, 1)
  assert.equal(service, 'UltraHTTP')
  assert.equal(action, 'cancel')
  assert.deepEqual([...args], ['synthetic'])
  assert.doesNotThrow(() => onSuccess())
  assert.doesNotThrow(() => onFailure({ code: 'UNKNOWN_REQUEST' }))
})

test('callers cannot replace the bridge functions', () => {
  assert.ok(Object.isFrozen(bridge(() => {})))
})

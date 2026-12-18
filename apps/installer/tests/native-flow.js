// Run with playwright-cli run-code. Exercises the native IPC boundary without
// starting UAC, changing a service, or granting this browser any system access.
async (page) => {
  const browser = page.context().browser()
  const fixture = async (available) => {
    const target = await browser.newPage({ viewport: { width: 800, height: 760 }, locale: 'en-US' })
    await target.addInitScript(({ available }) => {
      window.isTauri = true
      const callbacks = new Map()
      const listeners = new Map()
      let next = 0
      window.__maintenanceCalls = []
      window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: (id) => listeners.delete(id) }
      window.__TAURI_INTERNALS__ = {
        metadata: { currentWindow: { label: 'main' }, currentWebview: { label: 'main' } },
        transformCallback: (fn) => { const id = ++next; callbacks.set(id, fn); return id },
        unregisterCallback: (id) => callbacks.delete(id),
        invoke: async (cmd, args) => {
          if (cmd === 'plugin:event|listen') { const id = ++next; listeners.set(id, { event: args.event, handler: args.handler }); return id }
          if (cmd === 'plugin:event|unlisten') { listeners.delete(args.eventId); return }
          if (cmd === 'maintenance_context') return { preview: false, available, version: '1.2.0', currentVersion: '1.1.0', directory: 'C:\\Program Files\\Cage', mode: 'update', autoStart: true }
          if (cmd === 'maintenance_progress') return null
          window.__maintenanceCalls.push({ cmd, args })
        },
      }
      window.__maintenanceEmit = (payload) => {
        for (const [id, listener] of listeners) {
          if (listener.event === 'maintenance-progress') callbacks.get(listener.handler)?.({ event: listener.event, id, payload })
        }
      }
    }, { available })
    await target.goto('http://127.0.0.1:1421/')
    await target.getByText('1.1.0 → 1.2.0').waitFor()
    await target.clock.install()
    return target
  }
  const target = await fixture(true)
  await target.getByRole('button', { name: 'Update', exact: true }).click()
  await target.evaluate(() => window.__maintenanceEmit({ phase: 'running', progress: 7, canCancel: true, code: 'preparing_files', message: 'Preparing application files.' }))
  await target.clock.runFor(60000)
  if (await target.getByRole('progressbar').getAttribute('aria-valuenow') !== '7') throw new Error('Native progress must not advance on a timer')
  await target.getByRole('button', { name: 'Cancel update', exact: true }).click()
  await target.getByRole('dialog').getByRole('button', { name: 'Cancel update', exact: true }).click()
  if (!(await target.evaluate(() => window.__maintenanceCalls.some(c => c.cmd === 'maintenance_cancel')))) throw new Error('Cancel was not sent to the native task')
  await target.evaluate(() => window.__maintenanceEmit({ phase: 'running', progress: 55, canCancel: false, code: 'applying_changes', message: 'Updating Cage. Keep this window open.' }))
  if (await target.getByRole('button', { name: 'Cancel update', exact: true }).count()) throw new Error('Switch phase must not offer cancellation')
  await target.getByRole('button', { name: 'Close window', exact: true }).click()
  if (await target.getByRole('dialog').count()) throw new Error('Switch phase must not offer close cancellation')
  await target.evaluate(() => window.__maintenanceEmit({ phase: 'error', progress: 55, canCancel: false, message: 'Recovery is not complete. Retry.' }))
  await target.getByText('Recovery is not complete. Retry.', { exact: true }).waitFor()
  if (await target.getByRole('button', { name: 'Done', exact: true }).count()) throw new Error('Failure must never be shown as success')
  await target.screenshot({ path: 'output/playwright/installer-native-flow-error.png' })
  const missing = await fixture(false)
  if (!(await missing.getByRole('button', { name: 'Update', exact: true }).isDisabled())) throw new Error('Incomplete package must not start')
  await missing.getByRole('alert').getByText('This installer does not include application files. Download the full installer again.').waitFor()
  await target.close()
  await missing.close()
  return { result: 'passed', scenarios: ['native-event-progress', 'no-native-mock-timer', 'native-cancel', 'switch-cancel-disabled', 'failure-not-success', 'missing-payload-blocked'] }
}

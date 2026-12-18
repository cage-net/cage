import { useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Section } from '@/components/common/ConfigForm'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { backend, webManagement } from '@/lib/backend'

export function ManagementPassword() {
  const { t } = useTranslation(['settings', 'common'])
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  const setPassword = backend?.setManagementPassword
  const isWeb = import.meta.env.MODE === 'web'
  if (!isWeb && !setPassword) return null

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!setPassword || busy) return
    const fields = new FormData(event.currentTarget)
    const password = String(fields.get('password') ?? '')
    if (password !== fields.get('confirmation')) {
      setError(t('managementPassword.mismatch'))
      return
    }
    setBusy(true)
    setError('')
    try {
      await setPassword(password)
      setOpen(false)
      setSaved(true)
    } catch (error) {
      setError(String(error))
    } finally {
      setBusy(false)
    }
  }

  async function logout() {
    setBusy(true)
    setError('')
    try {
      await webManagement.logout()
    } catch (error) {
      setError(String(error))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Section title={t('managementPassword.title')}>
      {isWeb ? (
        <Button variant="outline" disabled={busy} onClick={() => void logout()}>{t('managementPassword.signOut')}</Button>
      ) : (
        <>
          <Button variant="outline" onClick={() => { setError(''); setSaved(false); setOpen(true) }}>{t('managementPassword.setButton')}</Button>
          {saved && <p role="status" className="mt-2 text-sm text-muted-foreground">{t('managementPassword.saved')}</p>}
          <Dialog open={open} onOpenChange={(value) => { if (!busy) setOpen(value) }}>
            <DialogContent>
              <DialogTitle className="text-base font-semibold">{t('managementPassword.dialogTitle')}</DialogTitle>
              <DialogDescription className="mt-2 text-sm text-muted-foreground">
                {t('managementPassword.dialogDescription')}
              </DialogDescription>
              <form className="mt-4 space-y-4" onSubmit={save}>
                <div className="space-y-2">
                  <Label htmlFor="new-management-password">{t('managementPassword.newPassword')}</Label>
                  <Input id="new-management-password" name="password" type="password" autoComplete="new-password" required disabled={busy} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="confirm-management-password">{t('managementPassword.confirmPassword')}</Label>
                  <Input id="confirm-management-password" name="confirmation" type="password" autoComplete="new-password" required disabled={busy} />
                </div>
                {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
                <div className="flex justify-end gap-2">
                  <Button type="button" variant="outline" onClick={() => setOpen(false)} disabled={busy}>{t('common:actions.cancel')}</Button>
                  <Button type="submit" disabled={busy}>{busy ? t('common:actions.saving') : t('common:actions.save')}</Button>
                </div>
              </form>
            </DialogContent>
          </Dialog>
        </>
      )}
      {isWeb && error && <p role="alert" className="mt-2 text-sm text-destructive">{error}</p>}
    </Section>
  )
}

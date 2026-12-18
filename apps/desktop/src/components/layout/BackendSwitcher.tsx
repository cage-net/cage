import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, ChevronsUpDown, Monitor, Plus, Server, Trash2 } from 'lucide-react'
import { remoteAddress, remoteBackends } from '@/lib/remote-backends'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

function nameOf(address: string) {
  return new URL(address).host
}

export function BackendSwitcher({ collapsed = false }: { collapsed?: boolean }) {
  const { t } = useTranslation(['shell', 'common'])
  const id = useId()
  const [addresses, setAddresses] = useState<string[]>([])
  const [dialog, setDialog] = useState<'add' | 'remove' | null>(null)
  const [busy, setBusy] = useState(false)
  const [httpAddress, setHttpAddress] = useState(false)
  const [problem, setProblem] = useState('')
  const summary = remoteAddress ? nameOf(remoteAddress) : t('common:labels.thisDevice')
  const Icon = remoteAddress ? Server : Monitor

  async function select(address: string | null) {
    try {
      await remoteBackends.open(address)
    } catch (error) {
      setProblem(String(error))
    }
  }

  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const form = event.currentTarget
    const fields = new FormData(form)
    let address: string
    setBusy(true)
    setProblem('')
    try {
      address = await remoteBackends.connect(String(fields.get('address')), String(fields.get('password')))
    } catch (error) {
      setProblem(String(error))
      return
    } finally {
      const password = form.elements.namedItem('password')
      if (password instanceof HTMLInputElement) password.value = ''
      setBusy(false)
    }
    setDialog(null)
    await select(address)
  }

  async function remove() {
    if (!remoteAddress || busy) return
    setBusy(true)
    setProblem('')
    try {
      await remoteBackends.forget(remoteAddress)
      setDialog(null)
      await select(null)
    } catch (error) {
      setProblem(String(error))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <DropdownMenu onOpenChange={(open) => {
        if (open) {
          setProblem('')
          void remoteBackends.list().then(setAddresses, (error: unknown) => setProblem(String(error)))
        }
      }}>
        <DropdownMenuTrigger
          aria-label={t('backendSwitcher.triggerAria', { name: summary })}
          title={summary}
          className={`group flex h-9 cursor-pointer items-center gap-2 rounded-lg text-[13px] outline-none transition-colors hover:bg-foreground/5 focus-visible:ring-1 focus-visible:ring-brand data-popup-open:bg-foreground/5 ${collapsed ? 'w-9 justify-center' : 'w-full min-w-0 px-2'}`}
        >
          <span className="grid size-6 shrink-0 place-items-center rounded-md bg-foreground/[0.07] text-muted-foreground group-hover:text-foreground">
            <Icon className="size-3.5" />
          </span>
          {!collapsed && <>
            <span className="min-w-0 flex-1 truncate text-left font-medium">{summary}</span>
            <ChevronsUpDown className="size-3.5 shrink-0 text-muted-foreground" />
          </>}
        </DropdownMenuTrigger>
        <DropdownMenuContent className="min-w-48 max-w-80">
          <DropdownMenuItem className="gap-2 px-2 py-1.5" onClick={() => void select(null)}>
            <Monitor className="text-muted-foreground" />
            <span className="flex-1">{t('common:labels.thisDevice')}</span>
            {!remoteAddress && <Check aria-label={t('backendSwitcher.currentAria')} />}
          </DropdownMenuItem>
          {addresses.map((address) => (
            <DropdownMenuItem key={address} className="gap-2 px-2 py-1.5" onClick={() => void select(address)} title={address}>
              <Server className="text-muted-foreground" />
              <span className="min-w-0 flex-1 truncate">{nameOf(address)}</span>
              {remoteAddress === address && <Check aria-label={t('backendSwitcher.currentAria')} />}
            </DropdownMenuItem>
          ))}
          <DropdownMenuSeparator />
          <DropdownMenuItem className="gap-2 px-2 py-1.5" onClick={() => { setHttpAddress(false); setDialog('add') }}>
            <Plus className="text-muted-foreground" />
            {t('backendSwitcher.add')}
          </DropdownMenuItem>
          {remoteAddress && (
            <DropdownMenuItem className="gap-2 px-2 py-1.5" onClick={() => setDialog('remove')}>
              <Trash2 className="text-muted-foreground" />
              {t('backendSwitcher.removeCurrent')}
            </DropdownMenuItem>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      {!dialog && problem && <p role="alert" className="p-2 text-xs text-destructive">{problem}</p>}
      <Dialog open={dialog !== null} onOpenChange={(open) => {
        if (!open && !busy) {
          setDialog(null)
          setProblem('')
        }
      }}>
        {dialog && (
          <DialogContent>
            <DialogTitle className="text-base font-semibold">
              {dialog === 'add' ? t('backendSwitcher.addTitle') : t('backendSwitcher.removeTitle')}
            </DialogTitle>
            {dialog === 'add' ? (
              <form className="mt-4 space-y-4" onSubmit={add}>
                <div className="space-y-2">
                  <Label htmlFor={`${id}-address`}>{t('backendSwitcher.address')}</Label>
                  <Input id={`${id}-address`} name="address" inputMode="url" placeholder="https://manage.example.com" onChange={(event) => setHttpAddress(event.target.value.trim().toLowerCase().startsWith('http://'))} required disabled={busy} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor={`${id}-password`}>{t('login.password')}</Label>
                  <Input id={`${id}-password`} name="password" type="password" autoComplete="off" required disabled={busy} />
                </div>
                {httpAddress && <p className="text-sm text-muted-foreground">{t('login.insecureLanHttp')}</p>}
                {problem && <p role="alert" className="text-sm text-destructive">{problem}</p>}
                <div className="flex justify-end gap-2">
                  <Button type="button" variant="outline" disabled={busy} onClick={() => { setDialog(null); setProblem('') }}>{t('common:actions.cancel')}</Button>
                  <Button type="submit" disabled={busy}>{busy ? t('common:actions.connecting') : t('common:actions.connect')}</Button>
                </div>
              </form>
            ) : (
              <>
                <DialogDescription className="mt-2 text-sm text-muted-foreground">
                  {t('backendSwitcher.removeDescription', { name: summary })}
                </DialogDescription>
                {problem && <p role="alert" className="mt-2 text-sm text-destructive">{problem}</p>}
                <div className="mt-4 flex justify-end gap-2">
                  <Button variant="outline" disabled={busy} onClick={() => { setDialog(null); setProblem('') }}>{t('common:actions.cancel')}</Button>
                  <Button variant="destructive" disabled={busy} onClick={() => void remove()}>{busy ? t('common:actions.removing') : t('common:actions.remove')}</Button>
                </div>
              </>
            )}
          </DialogContent>
        )}
      </Dialog>
    </>
  )
}
